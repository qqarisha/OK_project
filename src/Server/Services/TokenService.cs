using System.Security.Cryptography;

public class TokenService 
{
    public int TokenSizeBytes { get; } = 32;

    public int Hours { get; } = 24;

    public byte[] HashToken(byte[] token)
    {
        return SHA256.HashData(token);
    }

    private byte[] GenerateToken()
    {
        return RandomNumberGenerator.GetBytes(TokenSizeBytes);
    }

    public (byte[] token, byte[] hash, DateTime expiresAt) CreateToken()
    {
        var token = GenerateToken();
        var hash = HashToken(token);
        return (token, hash, DateTime.UtcNow.AddHours(Hours));
    }
}
