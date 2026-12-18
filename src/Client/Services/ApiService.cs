using System.Net.Http.Json;
using System.Net.Http.Headers;
using System.Net;

public class ApiService
{
    private readonly HttpClient _httpClient;

    private string? _token = null;

    private DateTime? _expiresAt = null;

    public long? CurrentUserId { get; private set; }

    public bool IsAuthorized 
    { 
        get
        {
            if (string.IsNullOrWhiteSpace(_token) || _expiresAt == null || _expiresAt <= DateTime.UtcNow) return false;
            return true;
        }
    }

    public ApiService(string baseUrl)
    {
        _httpClient = new HttpClient { BaseAddress = new Uri(baseUrl), Timeout = Timeout.InfiniteTimeSpan };
    }

    private void CheckAuthorization(HttpResponseMessage response)
    {
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            Logout();
        }
    }

    public async Task<bool> RegisterAsync(string login, string password)
    {
        var request = new RegisterRequest { Login = login, Password = password };
        using var canc = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        using var resp = await _httpClient.PostAsJsonAsync("/api/auth/register",  request, canc.Token);

        if (resp.IsSuccessStatusCode) return true;
        return false;
    }

    public async Task<bool> LoginAsync(string login, string password)
    {
        var request = new LoginRequest {  Login = login, Password = password };
        using var canc = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        using var resp = await _httpClient.PostAsJsonAsync("/api/auth/login", request, canc.Token);
        if (!resp.IsSuccessStatusCode ) return false;

        var logResp = await resp.Content.ReadFromJsonAsync<LoginResponse>(canc.Token);
        if (logResp == null || logResp.UserId <= 0) return false;

        _token = logResp.Token;
        _expiresAt = logResp.ExpiresAt;
        CurrentUserId = logResp.UserId;

        return true;
    }

    public void Logout()
    {
        _token = null;
        _expiresAt = null;
        CurrentUserId = null;
    }

    public async Task LogoutAsync()
    {
        if (!IsAuthorized)
        {
            Logout();
            return;
        }

        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var request = CreateAuthorizedRequest(HttpMethod.Post, "/api/auth/logout");
        using var response = await _httpClient.SendAsync(request, cancellation.Token);

        if (response.StatusCode != System.Net.HttpStatusCode.Unauthorized)
        {
            response.EnsureSuccessStatusCode();
        }

        Logout();
    }

    private HttpRequestMessage CreateAuthorizedRequest(HttpMethod method, string url)
    {
        if (!IsAuthorized) throw new InvalidOperationException("Нет авторизации");

        var mes = new HttpRequestMessage(method, url);
        mes.Headers.Authorization = new AuthenticationHeaderValue("Bearer",  _token);

        return mes;
    }

    public async Task<List<FileResponse>?> GetFilesAsync()
    {
        using var request = CreateAuthorizedRequest(HttpMethod.Get, "/api/files");
        using var canc = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        using var resp = await _httpClient.SendAsync(request, canc.Token);
        CheckAuthorization(resp);
        if (!resp.IsSuccessStatusCode) return null;

        var listFiles = await resp.Content.ReadFromJsonAsync<List<FileResponse>>(canc.Token);
        return listFiles;
    }

    public async Task<bool> DeleteFileAsync(long fileId)
    {
        using var request = CreateAuthorizedRequest(HttpMethod.Delete, $"/api/files/{fileId}");
        using var canc = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        using var resp = await _httpClient.SendAsync(request, canc.Token);
        CheckAuthorization(resp);
        return resp.IsSuccessStatusCode;
    }

    public async Task<FileResponse?> UploadFileAsync(string fileName, Stream fileStream, CancellationToken cancellationToken)
    {
        using var request = CreateAuthorizedRequest(HttpMethod.Post, $"/api/files?fileName={Uri.EscapeDataString(fileName)}");

        request.Content = new StreamContent(fileStream);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        using var resp = await _httpClient.SendAsync(request, cancellationToken);
        CheckAuthorization(resp);
        if (!resp.IsSuccessStatusCode) return null;

        var file = await resp.Content.ReadFromJsonAsync<FileResponse>(cancellationToken);
        return file;
    }

    public async Task<bool> DownloadFileAsync(long fileId, Stream outputStream, CancellationToken cancellationToken)
    {
        using var request = CreateAuthorizedRequest(HttpMethod.Get, $"/api/files/{fileId}");

        using var resp = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        CheckAuthorization(resp);
        if (!resp.IsSuccessStatusCode) return false;

        await using var stream = await resp.Content.ReadAsStreamAsync(cancellationToken);
        await stream.CopyToAsync(outputStream, 64 * 1024, cancellationToken);

        return true;
    }
}