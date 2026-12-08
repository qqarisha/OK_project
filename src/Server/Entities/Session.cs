public class Session
{
    public long Id { get; set; }

    public long UserId { get; set; }

    public string TokenHash { get; set; } = "";

    public DateTime ExpiresAt { get; set; }
}