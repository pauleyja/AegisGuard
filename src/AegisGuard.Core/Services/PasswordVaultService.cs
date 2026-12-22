using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Offline AES-256-GCM + PBKDF2-SHA256 encrypted local Password &amp; Identity Vault
/// with built-in cryptographically secure password generator and strength analyzer.
/// </summary>
public sealed class PasswordVaultService : IPasswordVaultService
{
    private const int SaltSize = 16;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeySize = 32;
    private const int Iterations = 300_000;

    private readonly string _vaultPath;
    private readonly List<VaultCredential> _credentials = new();
    private byte[]? _derivedKey;
    private byte[]? _salt;

    public bool IsVaultInitialized => File.Exists(_vaultPath);
    public bool IsUnlocked => _derivedKey is not null;

    public PasswordVaultService(IIncidentStore store, string? customVaultPath = null)
    {
        _vaultPath = string.IsNullOrWhiteSpace(customVaultPath)
            ? Path.Combine(store.DataDirectory, "vault.agv")
            : customVaultPath;
    }

    public async Task<OperationResult> CreateOrUnlockAsync(string masterPassword, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(masterPassword) || masterPassword.Length < 8)
            return OperationResult.Fail("Master password must be at least 8 characters long.");

        try
        {
            if (!File.Exists(_vaultPath))
            {
                _salt = RandomNumberGenerator.GetBytes(SaltSize);
                _derivedKey = DeriveKey(masterPassword, _salt);
                _credentials.Clear();
                await PersistVaultAsync(ct).ConfigureAwait(false);
                return OperationResult.Ok("Encrypted Password Vault created and unlocked (AES-256-GCM).");
            }

            var blob = await File.ReadAllBytesAsync(_vaultPath, ct).ConfigureAwait(false);
            if (blob.Length < SaltSize + NonceSize + TagSize)
                return OperationResult.Fail("Vault file is corrupted.");

            var salt = blob[..SaltSize];
            var nonce = blob[SaltSize..(SaltSize + NonceSize)];
            var tag = blob[(SaltSize + NonceSize)..(SaltSize + NonceSize + TagSize)];
            var ciphertext = blob[(SaltSize + NonceSize + TagSize)..];
            var key = DeriveKey(masterPassword, salt);
            var plaintext = new byte[ciphertext.Length];

            using (var aes = new AesGcm(key, TagSize))
            {
                aes.Decrypt(nonce, ciphertext, tag, plaintext);
            }

            var json = Encoding.UTF8.GetString(plaintext);
            var loaded = JsonSerializer.Deserialize<List<VaultCredential>>(json) ?? new List<VaultCredential>();

            _salt = salt;
            _derivedKey = key;
            _credentials.Clear();
            _credentials.AddRange(loaded);

            return OperationResult.Ok($"Password Vault unlocked ({_credentials.Count} saved credential(s)).");
        }
        catch (CryptographicException)
        {
            Lock();
            return OperationResult.Fail("Incorrect master password.");
        }
        catch (Exception ex)
        {
            Lock();
            return OperationResult.Fail($"Unable to unlock vault: {ex.Message}");
        }
    }

    public void Lock()
    {
        if (_derivedKey is not null)
        {
            CryptographicOperations.ZeroMemory(_derivedKey);
            _derivedKey = null;
        }
        _credentials.Clear();
    }

    public IReadOnlyList<VaultCredential> GetCredentials() =>
        IsUnlocked ? _credentials.OrderBy(c => c.SiteName).ToList() : Array.Empty<VaultCredential>();

    public async Task<OperationResult> SaveCredentialAsync(VaultCredential credential, CancellationToken ct = default)
    {
        if (!IsUnlocked)
            return OperationResult.Fail("Unlock the Password Vault first.");

        if (string.IsNullOrWhiteSpace(credential.SiteName) || string.IsNullOrWhiteSpace(credential.Password))
            return OperationResult.Fail("Site name and password are required.");

        credential.UpdatedUtc = DateTime.UtcNow;
        var existing = _credentials.FindIndex(c => c.Id == credential.Id);
        if (existing >= 0)
            _credentials[existing] = credential;
        else
            _credentials.Add(credential);

        await PersistVaultAsync(ct).ConfigureAwait(false);
        return OperationResult.Ok($"Saved encrypted credential for '{credential.SiteName}'.");
    }

    public async Task<OperationResult> DeleteCredentialAsync(string id, CancellationToken ct = default)
    {
        if (!IsUnlocked)
            return OperationResult.Fail("Unlock the Password Vault first.");

        var removed = _credentials.RemoveAll(c => c.Id == id);
        if (removed == 0)
            return OperationResult.Fail("Credential not found.");

        await PersistVaultAsync(ct).ConfigureAwait(false);
        return OperationResult.Ok("Credential removed from encrypted vault.");
    }

    public string GenerateStrongPassword(int length = 20, bool includeSymbols = true)
    {
        length = Math.Clamp(length, 12, 64);
        const string upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        const string lower = "abcdefghijkmnopqrstuvwxyz";
        const string digits = "23456789";
        const string symbols = "!@#$%^&*()-_=+[]{}";

        var charset = includeSymbols ? upper + lower + digits + symbols : upper + lower + digits;
        var chars = new char[length];
        chars[0] = upper[RandomNumberGenerator.GetInt32(upper.Length)];
        chars[1] = lower[RandomNumberGenerator.GetInt32(lower.Length)];
        chars[2] = digits[RandomNumberGenerator.GetInt32(digits.Length)];
        chars[3] = includeSymbols ? symbols[RandomNumberGenerator.GetInt32(symbols.Length)] : upper[RandomNumberGenerator.GetInt32(upper.Length)];

        for (var i = 4; i < length; i++)
        {
            chars[i] = charset[RandomNumberGenerator.GetInt32(charset.Length)];
        }

        // Fisher-Yates shuffle with CSPRNG
        for (var i = chars.Length - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string(chars);
    }

    public (int Score, string Label) EvaluatePasswordStrength(string password)
    {
        if (string.IsNullOrEmpty(password))
            return (0, "Empty");

        var score = 0;
        if (password.Length >= 8) score += 20;
        if (password.Length >= 12) score += 20;
        if (password.Length >= 16) score += 15;
        if (password.Any(char.IsUpper)) score += 10;
        if (password.Any(char.IsLower)) score += 10;
        if (password.Any(char.IsDigit)) score += 10;
        if (password.Any(c => !char.IsLetterOrDigit(c))) score += 15;

        score = Math.Clamp(score, 0, 100);
        var label = score switch
        {
            >= 85 => "Very Strong",
            >= 65 => "Strong",
            >= 45 => "Fair",
            _ => "Weak"
        };
        return (score, label);
    }

    private async Task PersistVaultAsync(CancellationToken ct)
    {
        if (_derivedKey is null || _salt is null)
            throw new InvalidOperationException("Vault is locked.");

        var dir = Path.GetDirectoryName(_vaultPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var json = JsonSerializer.Serialize(_credentials);
        var plaintext = Encoding.UTF8.GetBytes(json);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        using (var aes = new AesGcm(_derivedKey, TagSize))
        {
            aes.Encrypt(nonce, plaintext, ciphertext, tag);
        }

        await using var fs = File.Create(_vaultPath);
        await fs.WriteAsync(_salt, ct).ConfigureAwait(false);
        await fs.WriteAsync(nonce, ct).ConfigureAwait(false);
        await fs.WriteAsync(tag, ct).ConfigureAwait(false);
        await fs.WriteAsync(ciphertext, ct).ConfigureAwait(false);
    }

    private static byte[] DeriveKey(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, KeySize);
}
