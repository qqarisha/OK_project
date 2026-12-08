public class StoredFile
{
    public long Id { get; set; }

    public long UserId { get; set; }

    public string FileName { get; set; } = "";

    public string FilePath { get; set; } = "";

    public long FileSize { get; set; }
}