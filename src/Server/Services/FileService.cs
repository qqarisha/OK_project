using Microsoft.EntityFrameworkCore;

public class FileService
{
    private readonly ApplicationContext _context;

    private readonly string _storagePath;

    public FileService(ApplicationContext context, IWebHostEnvironment env)
    {
        _context = context;
        _storagePath = Path.Combine(env.ContentRootPath, "Storage");
    }

    public async Task<List<FileResponse>> GetFilesAsync(long userId)
    {
        var files = await _context.StoredFiles.Where(f => f.UserId == userId).Select(f => new FileResponse
        {
            Id = f.Id,
            FileName = f.FileName,
            FilePath = f.FilePath,
            FileSize = f.FileSize
        }).ToListAsync();
        return files;
    }

    public async Task<FileResponse> UploadFileAsync(long userId, string fileName, Stream fileStream, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(fileName)) throw new ArgumentException("Введите имя файла", nameof(fileName));
        DirectoryInfo dir = Directory.CreateDirectory(Path.Combine(_storagePath, userId.ToString()));

        var fileId = Guid.NewGuid().ToString() + ".enc";
        var filePath = Path.Combine(dir.FullName, fileId);

        bool fileCreated = false;
        StoredFile f;
        try
        {
            await using (var fstream = new FileStream(filePath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, true))
            {
                fileCreated = true;
                await fileStream.CopyToAsync(fstream, 64 * 1024, cancellationToken);
            }

            FileInfo resFile = new FileInfo(filePath);

            f = new StoredFile
            {
                UserId = userId,
                FileName = fileName,
                FilePath = $"/{userId}/{fileId}",
                FileSize = resFile.Length
            };

            _context.StoredFiles.Add(f);
            cancellationToken.ThrowIfCancellationRequested();
            await _context.SaveChangesAsync();
        }
        catch
        {
            if (fileCreated)
            {
                try
                {
                    File.Delete(filePath);
                }
                catch (Exception ex)
                {
                    Console.WriteLine(ex.Message);
                }
            }

            throw;
        }

        var resp = new FileResponse
        {
            Id = f.Id,
            FileName = f.FileName,
            FilePath = f.FilePath,
            FileSize = f.FileSize
        };

        return resp;
    }

    public async Task<StoredFile?> GetFileAsync(long userId, long fileId)
    {
        return await _context.StoredFiles.FirstOrDefaultAsync(f => f.Id == fileId && f.UserId == userId);
    }

    public async Task<FileStream?> DownloadFileAsync(long userId, long fileId)
    {
        var file_row = await GetFileAsync(userId, fileId);
        if (file_row == null) return null;

        string filePath = Path.Combine(_storagePath, file_row.FilePath.Substring(1));
        try
        {
            var fstream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 64 * 1024, true);
            return fstream;
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
    }

    public async Task<bool> DeleteFileAsync(long userId, long fileId)
    {
        var file_row = await GetFileAsync(userId, fileId);
        if (file_row == null) return false;

        string filePath = Path.Combine(_storagePath, file_row.FilePath.Substring(1));

        _context.StoredFiles.Remove(file_row);
        await _context.SaveChangesAsync();

        try
        {
            File.Delete(filePath);
        }
        catch (Exception  ex)
        {
            Console.WriteLine(ex.Message);
        }

        return true;
    }

    public async Task CleanupOrphanFilesAsync()
    {
        if (!Directory.Exists(_storagePath)) return;

        var dbpaths = await _context.StoredFiles.Select(f => f.FilePath).ToListAsync();
        var hdbpaths = dbpaths.Select(p => p.Substring(1).Replace('/', Path.DirectorySeparatorChar)).ToHashSet();

        string[] files = Directory.GetFiles(_storagePath, "*.enc", SearchOption.AllDirectories);

        foreach (var path in files)
        {
            var p = Path.GetRelativePath(_storagePath, path);
            if (!hdbpaths.Contains(p))
            {
                try
                {
                    File.Delete(path);
                }
                catch (Exception ex)
                {
                    Console.WriteLine(ex.Message);
                }
            }
        }
    }
}   