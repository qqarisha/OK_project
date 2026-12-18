using Microsoft.EntityFrameworkCore;
using Npgsql;

public class AuthService 
{
    private readonly ApplicationContext _context;

    private readonly PasswordHasher _passwordHasher;

    private readonly TokenService _tokenService;

    public AuthService(ApplicationContext context, PasswordHasher hasher, TokenService serv)
    {
        _context = context;
        _passwordHasher = hasher;
        _tokenService = serv;
    }

    public async Task<bool> RegisterAsync(RegisterRequest request)
    {
        if (request == null) throw new ArgumentNullException(nameof(request), "Логин и пароль не может быть null");
        if (string.IsNullOrWhiteSpace(request.Login) || string.IsNullOrWhiteSpace(request.Password)) throw new ArgumentException("Логин и пароль не могут быть пустыми", nameof(request));
        if (request.Login.Length > 100) throw new ArgumentOutOfRangeException(nameof(request), "Логин должен быть не более 100 символов");

        bool exists = await _context.Users.AnyAsync(u => u.Login == request.Login);
        if (exists) return false;

        var passHash = _passwordHasher.CreatePasswordHash(request.Password);

        var user = new User();
        user.Login = request.Login;
        user.PasswordHash = Convert.ToBase64String(passHash.hash);
        user.Salt = Convert.ToBase64String(passHash.salt);

        _context.Users.Add(user);
        try
        {
            await _context.SaveChangesAsync();
        }
        catch (DbUpdateException dbex)
        {
            if (dbex.InnerException is PostgresException pgex)
            {
                if (pgex.SqlState == PostgresErrorCodes.UniqueViolation)
                {
                    if (pgex.ConstraintName == "IX_users_Login")
                    {
                        _context.Entry(user).State = EntityState.Detached;
                        return false;
                    }
                }
            }


                throw;
        }
        
        return true;
    }

    public async Task<LoginResponse?> LoginAsync(LoginRequest request)
    {
        if (request == null) throw new ArgumentNullException(nameof(request), "Логин и пароль не может быть null");
        if (string.IsNullOrWhiteSpace(request.Login) || string.IsNullOrWhiteSpace(request.Password)) throw new ArgumentException("Логин и пароль не могут быть пустыми", nameof(request));
        if (request.Login.Length > 100) throw new ArgumentOutOfRangeException(nameof(request), "Логин должен быть не более 100 символов");

        User? user = await _context.Users.FirstOrDefaultAsync(u => u.Login == request.Login);
        if (user == null) return null;

        bool pas = _passwordHasher.VerifyPassword(request.Password, Convert.FromBase64String(user.Salt), Convert.FromBase64String(user.PasswordHash));
        if (!pas) return null;

        var token = _tokenService.CreateToken();
        var session = new Session();
        session.UserId = user.Id;
        session.TokenHash = Convert.ToBase64String(token.hash);
        session.ExpiresAt = token.expiresAt;

        _context.Sessions.Add(session);
        await _context.SaveChangesAsync();

        var response = new LoginResponse();
        response.UserId = user.Id;
        response.Token = Convert.ToBase64String(token.token);
        response.ExpiresAt = token.expiresAt;

        return response;
    }

    public async Task<long?> GetUserIdByTokenAsync(string token)
    {
        string? tokenHash = GetTokenHash(token);
        if (tokenHash == null) return null;

        Session? session = await _context.Sessions
            .FirstOrDefaultAsync(s => s.TokenHash == tokenHash);

        if (session == null || session.ExpiresAt <= DateTime.UtcNow) return null;
        return session.UserId;
    }

    public async Task<bool> LogoutAsync(string token, CancellationToken cancellationToken)
    {
        string? tokenHash = GetTokenHash(token);
        if (tokenHash == null) return false;

        var now = DateTime.UtcNow;
        int deleted = await _context.Sessions.Where(s => s.TokenHash == tokenHash && s.ExpiresAt > now)
            .ExecuteDeleteAsync(cancellationToken);

        return deleted > 0;
    }

    private string? GetTokenHash(string token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;

        byte[] tokenBytes;
        try
        {
            tokenBytes = Convert.FromBase64String(token);
        }
        catch (FormatException)
        {
            return null;
        }

        if (tokenBytes.Length != _tokenService.TokenSizeBytes) return null;

        return Convert.ToBase64String(_tokenService.HashToken(tokenBytes));
    }
}

