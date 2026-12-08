public static class AuthorizationHelper
{
    public static string? GetToken(HttpRequest request)
    {
        var header = request.Headers.Authorization.ToString();
        bool exists = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase);
        if (!exists) return null;

        var token = header.Remove(0, 7);
        if (string.IsNullOrWhiteSpace(token)) return null;
        return token;
    }

    public static async Task<long?> GetAuthorizedUserIdAsync(HttpRequest request, AuthService authService)
    {
        var token = GetToken(request);
        if (token == null) return null;

        return await authService.GetUserIdByTokenAsync(token);
    }
}