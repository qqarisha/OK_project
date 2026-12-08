using System.Security.Cryptography;

public class PasswordHasher
{

    public int SaltSizeBytes { get; } = 16;

    public int HashSizeBytes { get; } = 32;

    public int Iterations { get; } = 600000;

    private byte[] GenerateSalt()
    {
        return RandomNumberGenerator.GetBytes(SaltSizeBytes);
    }

    private byte[] HashPassword(string password, byte[] salt)
    {
        return Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashSizeBytes);
    }

    public bool VerifyPassword(string password, byte[] salt, byte[] hash)
    {
        var hashPass = HashPassword(password, salt);
        return CryptographicOperations.FixedTimeEquals(hashPass, hash);
    }

    public (byte[] hash, byte[] salt) CreatePasswordHash(string password)
    {
        var salt = GenerateSalt();
        var hash = HashPassword(password, salt);

        return (hash, salt);
    }
}