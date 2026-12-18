using Microsoft.EntityFrameworkCore;

public class ClientDbContext : DbContext
{
    public DbSet<StoredKey> FileKeys => Set<StoredKey>();

    public ClientDbContext(DbContextOptions<ClientDbContext> options) : base(options)
    {
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<StoredKey>(entity =>
        {
            entity.ToTable("file_keys");
            entity.HasKey(k => new { k.UserId, k.FileId });
            entity.Property(k => k.EncryptionKey).IsRequired();
        });
    }
}