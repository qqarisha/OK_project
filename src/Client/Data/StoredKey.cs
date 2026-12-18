public class StoredKey
{
    public long UserId { get; set; }

    public long FileId { get; set; }

    public byte[] EncryptionKey { get; set; } = Array.Empty<byte>();
}