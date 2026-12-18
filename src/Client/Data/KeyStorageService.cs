using Microsoft.EntityFrameworkCore;

public class KeyStorageService
{
    private const int keySizeBytes = 16;
    private readonly DbContextOptions<ClientDbContext> _options;

    public KeyStorageService(DbContextOptions<ClientDbContext> options)
    {
        _options = options;
    }

    public async Task SaveKeyAsync(long userId, long fileId, byte[] key, CancellationToken cancellationToken = default)
    {
        if (userId <= 0) throw new ArgumentOutOfRangeException(nameof(userId));
        if (fileId <= 0) throw new ArgumentOutOfRangeException(nameof(fileId));
        if (key == null || key.Length != keySizeBytes) throw new ArgumentException("Ключ должен иметь длину 128 бит.", nameof(key));

        byte[] keyBytes = (byte[])key.Clone();

        await using var context = new ClientDbContext(_options);
        var storedKey = await context.FileKeys.FirstOrDefaultAsync(
            k => k.UserId == userId && k.FileId == fileId,
            cancellationToken);

        if (storedKey == null)
        {
            context.FileKeys.Add(new StoredKey
            {
                UserId = userId,
                FileId = fileId,
                EncryptionKey = keyBytes
            });
        }
        else
        {
            storedKey.EncryptionKey = keyBytes;
        }

        await context.SaveChangesAsync(cancellationToken);
    }

    public async Task<byte[]?> GetKeyAsync(long userId, long fileId, CancellationToken cancellationToken = default)
    {
        if (userId <= 0) throw new ArgumentOutOfRangeException(nameof(userId));
        if (fileId <= 0) throw new ArgumentOutOfRangeException(nameof(fileId));

        await using var context = new ClientDbContext(_options);
        var storedKey = await context.FileKeys.AsNoTracking().FirstOrDefaultAsync(
            k => k.UserId == userId && k.FileId == fileId,
            cancellationToken);

        byte[]? key = storedKey?.EncryptionKey;
        return key?.Length == keySizeBytes ? key : null;
    }

    public async Task DeleteKeyAsync(long userId, long fileId, CancellationToken cancellationToken = default)
    {
        await using var context = new ClientDbContext(_options);
        var storedKey = await context.FileKeys.FirstOrDefaultAsync(
            k => k.UserId == userId && k.FileId == fileId,
            cancellationToken);

        if (storedKey == null) return;

        context.FileKeys.Remove(storedKey);
        await context.SaveChangesAsync(cancellationToken);
    }
}
