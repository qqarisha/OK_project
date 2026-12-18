using Microsoft.EntityFrameworkCore;

public static class ClientDatabase
{
    public static DbContextOptions<ClientDbContext> CreateOptions()
    {
        string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "OKProject");

        Directory.CreateDirectory(directory);

        string dbPath = Path.Combine(directory, "client.db");
        return new DbContextOptionsBuilder<ClientDbContext>().UseSqlite($"Data Source={dbPath}").Options;
    }

    public static async Task InitializeAsync(DbContextOptions<ClientDbContext> options)
    {
        await using var context = new ClientDbContext(options);
        await context.Database.EnsureCreatedAsync();
    }
}