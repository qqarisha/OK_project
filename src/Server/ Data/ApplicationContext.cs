using Microsoft.EntityFrameworkCore;
public class ApplicationContext : DbContext
{
	public DbSet<User> Users { get; set; } = null!;

	public DbSet<Session> Sessions { get; set; } = null!;

	public DbSet<StoredFile> StoredFiles { get; set; } = null!;

	public ApplicationContext(DbContextOptions<ApplicationContext> options)
		: base(options)
	{
	}

	protected override void OnModelCreating(ModelBuilder modelBuilder)
	{
		modelBuilder.Entity<User>().ToTable("users");
		modelBuilder.Entity<User>().HasKey(u => u.Id);
		modelBuilder.Entity<User>().HasIndex(u => u.Login).IsUnique();
		modelBuilder.Entity<User>().Property(u => u.Login).IsRequired().HasMaxLength(100);
		modelBuilder.Entity<User>().Property(u => u.PasswordHash).IsRequired();
		modelBuilder.Entity<User>().Property(u => u.Salt).IsRequired();

		modelBuilder.Entity<Session>().ToTable("sessions");
		modelBuilder.Entity<Session>().HasKey(s => s.Id);
		modelBuilder.Entity<Session>().HasOne<User>().WithMany().HasForeignKey(s => s.UserId);
		modelBuilder.Entity<Session>().Property(s => s.TokenHash).IsRequired();
		modelBuilder.Entity<Session>().HasIndex(s => s.TokenHash).IsUnique();

		modelBuilder.Entity<StoredFile>().ToTable("files");
		modelBuilder.Entity<StoredFile>().HasKey(s => s.Id);
		modelBuilder.Entity<StoredFile>().HasOne<User>().WithMany().HasForeignKey(s => s.UserId);
		modelBuilder.Entity<StoredFile>().Property(s => s.FileName).IsRequired();
		modelBuilder.Entity<StoredFile>().Property(s => s.FilePath).IsRequired();
	}
}