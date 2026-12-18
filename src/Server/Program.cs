using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

var connection = builder.Configuration.GetConnectionString("DefaultConnection");

builder.Services.AddDbContext<ApplicationContext>(options => options.UseNpgsql(connection));

builder.Services.AddSingleton<PasswordHasher>();
builder.Services.AddScoped<AuthService>();
builder.Services.AddSingleton<TokenService>();
builder.Services.AddScoped<FileService>();
builder.Services.AddHostedService<SessionCleanupService>();

var app = builder.Build();

try
{
    await using (var scope = app.Services.CreateAsyncScope())
    {
        var fileService = scope.ServiceProvider.GetRequiredService<FileService>();
        await fileService.CleanupOrphanFilesAsync();
    }
}
catch (Exception ex)
{
    app.Logger.LogError(ex, "Ошибка при очистке файлов-сирот");
}

AuthEndpoints.MapAuthEndpoints(app);
FileEndpoints.MapFileEndpoints(app);

app.Run();
