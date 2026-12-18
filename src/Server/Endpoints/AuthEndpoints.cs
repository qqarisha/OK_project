public static class AuthEndpoints
{
    public static void MapAuthEndpoints(WebApplication app)
    {
        app.MapPost("/api/auth/register",
            async (RegisterRequest request, AuthService authService) =>
            {
                try
                {
                    bool result = await authService.RegisterAsync(request);

                    if (result) return Results.Created();
                    return Results.Conflict();
                }
                catch (ArgumentException)
                {
                    return Results.BadRequest();
                }
            });

        app.MapPost("/api/auth/login",
            async (LoginRequest request, AuthService authService) =>
            {
                try
                {
                    LoginResponse? response = await authService.LoginAsync(request);
                    if (response != null) return Results.Ok(response);
                    return Results.Unauthorized();
                }
                catch (ArgumentException)
                {
                    return Results.BadRequest();
                }
            }
        );

        app.MapPost("/api/auth/logout",
            async (HttpRequest request, AuthService authService) =>
            {
                string? token = AuthorizationHelper.GetToken(request);
                if (token == null) return Results.Unauthorized();

                bool deleted = await authService.LogoutAsync(
                    token, request.HttpContext.RequestAborted);

                if (!deleted) return Results.Unauthorized();
                return Results.NoContent();
            });
    }
}