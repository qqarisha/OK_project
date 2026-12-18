public class LoginResponse
{
    public long UserId { get; set; }

    public string Token { get; set; } = "";

    public DateTime ExpiresAt { get; set; }
}