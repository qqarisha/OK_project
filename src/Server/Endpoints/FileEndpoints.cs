using Microsoft.AspNetCore.Http.Features;

public static class FileEndpoints
{
    public static void MapFileEndpoints(WebApplication app)
    {
        app.MapGet("/api/files",
            async (HttpRequest request, AuthService authService, FileService fileService) =>
            {
                var userId = await AuthorizationHelper.GetAuthorizedUserIdAsync(request, authService);
                if (userId == null) return Results.Unauthorized();

                var files = await fileService.GetFilesAsync(userId.Value);
                return Results.Ok(files);
            }
        );

        app.MapPost("/api/files",
            async (HttpRequest request, AuthService authService, FileService fileService, string fileName) =>
            {
                if (request.ContentType != "application/octet-stream") return Results.StatusCode(415);

                var userId = await AuthorizationHelper.GetAuthorizedUserIdAsync(request, authService);
                if (userId == null) return Results.Unauthorized();

                var feature = request.HttpContext.Features.Get<IHttpMaxRequestBodySizeFeature>();
                if (feature == null || feature.IsReadOnly == true) return Results.StatusCode(500);
                feature.MaxRequestBodySize = 50L * 1024 * 1024 * 1024;

                try
                {
                    var resp = await fileService.UploadFileAsync(userId.Value, fileName, request.Body, request.HttpContext.RequestAborted);
                    return Results.Created($"/api/files/{resp.Id}", resp);
                }
                catch (ArgumentException)
                {
                    return Results.BadRequest();
                }
                

            }
        );

        app.MapGet("/api/files/{fileId}", 
            async (HttpRequest request, AuthService authService, FileService fileService, long fileId) =>
            {
                var userId = await AuthorizationHelper.GetAuthorizedUserIdAsync(request, authService);
                if (userId == null) return Results.Unauthorized();

                FileStream? fStream = await fileService.DownloadFileAsync(userId.Value, fileId);
                if (fStream == null) return Results.NotFound();

                return Results.File(fStream, "application/octet-stream");
            }
        );

        app.MapDelete("/api/files/{fileId}",
            async (HttpRequest request, AuthService authService, FileService fileService, long fileId) =>
            {
                var userId = await AuthorizationHelper.GetAuthorizedUserIdAsync(request, authService);
                if (userId == null) return Results.Unauthorized();

                bool del = await fileService.DeleteFileAsync(userId.Value, fileId);
                if (del == false) return Results.NotFound();

                return Results.NoContent();
            }
        );
    }
}