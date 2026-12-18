using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using System.Text.Json;
using System.Net;

DbContextOptions<ClientDbContext> dbOptions;

try
{
    dbOptions = ClientDatabase.CreateOptions();
    await ClientDatabase.InitializeAsync(dbOptions);
}
catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine($"Не удалось открыть локальную базу ключей. {ex.Message}");
    return;
}

var keyStorage = new KeyStorageService(dbOptions);
var fileCrypto = new FileCryptoService();

var apiServ = new ApiService("http://localhost:5209");

async Task UserMenuAsync(ApiService apiServ)
{
    while (apiServ.IsAuthorized)
    {
        Console.WriteLine("1. Показать список файлов");
        Console.WriteLine("2. Загрузить файл");
        Console.WriteLine("3. Скачать файл");
        Console.WriteLine("4. Удалить файл");
        Console.WriteLine("0. Выйти из аккаунта");
        Console.Write("Выберите пункт меню: ");

        var ans = Console.ReadLine();

        try
        {
            switch (ans)
            {
                case "1":
                    {
                        var resp = await apiServ.GetFilesAsync();

                        if (resp == null) Console.WriteLine("Не удалось получить список файлов");
                        else if (resp.Count == 0) Console.WriteLine("У вас пока нет файлов");
                        else
                        {
                            foreach (var file in resp)
                            {
                                Console.WriteLine("----------------------------------------");
                                Console.WriteLine($"ID:       {file.Id}");
                                Console.WriteLine($"Название: {file.FileName}");
                                Console.WriteLine($"Путь:     {file.FilePath}");
                                Console.WriteLine($"Размер:   {file.FileSize:N0} байт");
                            }
                            Console.WriteLine("----------------------------------------");
                        }

                        break;
                    }


                case "2":
                    {
                        Console.Write("Введите путь к файлу: ");
                        string filePath = Console.ReadLine() ?? "";

                        Console.WriteLine("Выберите алгоритм шифрования:");
                        Console.WriteLine("1. RC6");
                        Console.WriteLine("2. MacGuffin");
                        Console.Write("Ваш выбор: ");

                        string algorithm = Console.ReadLine() ?? "";

                        Console.WriteLine("Выберите режим шифрования:");
                        Console.WriteLine("1. ECB");
                        Console.WriteLine("2. CBC");
                        Console.WriteLine("3. PCBC");
                        Console.WriteLine("4. CFB");
                        Console.WriteLine("5. OFB");
                        Console.WriteLine("6. CTR");
                        Console.WriteLine("7. Random Delta");
                        Console.Write("Ваш выбор: ");

                        string mode = Console.ReadLine() ?? "";

                        string padding = "None";

                        if (mode == "1" || mode == "2" || mode == "3")
                        {
                            Console.WriteLine("Выберите режим набивки:");
                            Console.WriteLine("1. Zeros");
                            Console.WriteLine("2. ANSI X9.23");
                            Console.WriteLine("3. PKCS7");
                            Console.WriteLine("4. ISO 10126");
                            Console.Write("Ваш выбор: ");

                            padding = Console.ReadLine() ?? "";
                        }

                        if (!File.Exists(filePath))
                        {
                            Console.WriteLine("Файл не найден.");
                            break;
                        }

                        byte? algorithmId = algorithm switch
                        {
                            "1" => FileHeader.AlgorithmRc6,
                            "2" => FileHeader.AlgorithmMacGuffin,
                            _ => null
                        };

                        EncryptionMode? encryptionMode = mode switch
                        {
                            "1" => EncryptionMode.ECB,
                            "2" => EncryptionMode.CBC,
                            "3" => EncryptionMode.PCBC,
                            "4" => EncryptionMode.CFB,
                            "5" => EncryptionMode.OFB,
                            "6" => EncryptionMode.CTR,
                            "7" => EncryptionMode.RandomDelta,
                            _ => null
                        };

                        PaddingMode? paddingMode = padding switch
                        {
                            "1" => PaddingMode.Zeros,
                            "2" => PaddingMode.AnsiX923,
                            "3" => PaddingMode.PKCS7,
                            "4" => PaddingMode.ISO10126,
                            "None" => PaddingMode.None,
                            _ => null
                        };

                        if (!algorithmId.HasValue || !encryptionMode.HasValue || !paddingMode.HasValue)
                        {
                            Console.WriteLine("Некорректный выбор алгоритма, режима или набивки.");
                            break;
                        }

                        Console.WriteLine("Параметры загрузки выбраны.");

                        if (apiServ.CurrentUserId is not long userId || userId <= 0)
                        {
                            Console.WriteLine("Не удалось определить ID пользователя. Войдите заново.");
                            break;
                        }

                        string tempPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.enc");

                        using var encryptedFile = new FileStream(tempPath, new FileStreamOptions
                        {
                            Mode = FileMode.CreateNew,
                            Access = FileAccess.ReadWrite,
                            Share = FileShare.None,
                            Options = FileOptions.Asynchronous | FileOptions.DeleteOnClose
                        });

                        byte[] key;

                        using (var sourceFile = File.OpenRead(filePath))
                        {
                            key = await fileCrypto.EncryptAsync(
                                sourceFile,
                                encryptedFile,
                                algorithmId.Value,
                                encryptionMode.Value,
                                paddingMode.Value,
                                sourceFile.Length);
                        }

                        encryptedFile.Position = 0;

                        var uploadedFile = await apiServ.UploadFileAsync(
                            Path.GetFileName(filePath),
                            encryptedFile,
                            CancellationToken.None);

                        if (uploadedFile == null)
                        {
                            Console.WriteLine("Не удалось загрузить файл.");
                            break;
                        }

                        try
                        {
                            await keyStorage.SaveKeyAsync(userId, uploadedFile.Id, key);
                        }
                        catch (Exception ex) when (
                            ex is Microsoft.EntityFrameworkCore.DbUpdateException
                                or Microsoft.Data.Sqlite.SqliteException
                                or System.Security.Cryptography.CryptographicException)
                        {
                            throw new InvalidOperationException(
                                $"Файл загружен с ID {uploadedFile.Id}, но ключ сохранить не удалось.",
                                ex);
                        }

                        Console.WriteLine("Загрузка файла прошла успешно");
                        break;
                    }

                case "3":
                    {
                        Console.Write("Введите ID файла: ");
                        if (!long.TryParse(Console.ReadLine(), out long fileId) || fileId <= 0)
                        {
                            Console.WriteLine("Некорректный ID файла");
                            break;
                        }

                        Console.Write("Введите путь для сохранения файла: ");
                        string savePath = Console.ReadLine() ?? "";

                        if (string.IsNullOrWhiteSpace(savePath))
                        {
                            Console.WriteLine("Укажите путь для сохранения файла.");
                            break;
                        }

                        string destinationDirectory;
                        try
                        {
                            destinationDirectory = Path.GetFullPath(savePath);
                        }
                        catch (ArgumentException)
                        {
                            Console.WriteLine("Некорректный путь для сохранения файла.");
                            break;
                        }

                        if (File.Exists(destinationDirectory))
                        {
                            Console.WriteLine("По указанному пути уже существует файл. Укажите папку.");
                            break;
                        }

                        var files = await apiServ.GetFilesAsync();
                        if (files == null)
                        {
                            Console.WriteLine("Не удалось получить список файлов.");
                            break;
                        }

                        var selectedFile = files.FirstOrDefault(file => file.Id == fileId);
                        if (selectedFile == null)
                        {
                            Console.WriteLine("Файл с указанным ID не найден.");
                            break;
                        }

                        string fileName = Path.GetFileName(selectedFile.FileName);
                        if (string.IsNullOrWhiteSpace(fileName) || fileName is "." or "..")
                        {
                            Console.WriteLine("Сервер вернул некорректное имя файла.");
                            break;
                        }

                        string destinationPath = Path.Combine(destinationDirectory, fileName);
                        if (File.Exists(destinationPath) || Directory.Exists(destinationPath))
                        {
                            Console.WriteLine("Место для сохранения файла уже занято.");
                            break;
                        }

                        if (apiServ.CurrentUserId is not long userId || userId <= 0)
                        {
                            Console.WriteLine("Не удалось определить ID пользователя. Войдите заново.");
                            break;
                        }

                        Console.WriteLine("Параметры скачивания выбраны.");

                        byte[]? key = await keyStorage.GetKeyAsync(userId, fileId);
                        if (key == null)
                        {
                            Console.WriteLine("Ключ шифрования для этого файла не найден.");
                            break;
                        }

                        string encryptedPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.enc");

                        using var encryptedFile = new FileStream(encryptedPath, new FileStreamOptions
                        {
                            Mode = FileMode.CreateNew,
                            Access = FileAccess.ReadWrite,
                            Share = FileShare.None,
                            Options = FileOptions.Asynchronous | FileOptions.DeleteOnClose
                        });

                        if (!await apiServ.DownloadFileAsync(fileId, encryptedFile, CancellationToken.None))
                        {
                            Console.WriteLine("Не удалось скачать файл.");
                            break;
                        }

                        encryptedFile.Position = 0;
                        Directory.CreateDirectory(destinationDirectory);

                        string temporaryPath = Path.Combine(destinationDirectory, $"{Guid.NewGuid():N}.tmp");
                        var outputFile = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write);

                        try
                        {
                            using (outputFile)
                            {
                                await fileCrypto.DecryptAsync(encryptedFile, outputFile, key);
                            }

                            File.Move(temporaryPath, destinationPath);
                        }
                        finally
                        {
                            File.Delete(temporaryPath);
                        }

                        Console.WriteLine("Скачивание прошло успешно.");
                        break;
                    }

                case "4":
                    {
                        Console.WriteLine("Введите ID файла:");
                        var ans_id = Console.ReadLine();

                        if (!long.TryParse(ans_id, out long id) || id <= 0)
                        {
                            Console.WriteLine("Некорректный ID файла");
                            break;
                        }

                        Console.WriteLine("Подтвердите удаление файла (y/n)");
                        var input = Console.ReadLine();

                        if (input == "y")
                        {
                            if (apiServ.CurrentUserId is not long userId || userId <= 0)
                            {
                                Console.WriteLine("Не удалось определить ID пользователя. Войдите заново.");
                                break;
                            }

                            bool resp = await apiServ.DeleteFileAsync(id);
                            if (!resp)
                            {
                                Console.WriteLine("Не удалось удалить файл");
                                break;
                            }

                            try
                            {
                                await keyStorage.DeleteKeyAsync(userId, id);
                            }
                            catch (Exception ex) when (ex is Microsoft.EntityFrameworkCore.DbUpdateException or Microsoft.Data.Sqlite.SqliteException)
                            {
                                throw new InvalidOperationException("Файл удалён с сервера, но его ключ не удалось удалить из SQLite.", ex);
                            }

                            Console.WriteLine("Удаление прошло успешно");
                            break;
                        }
                        else if (input == "n")
                        {
                            Console.WriteLine("Удаление отменено");
                            break;
                        }

                        Console.WriteLine("Некорректный ответ");
                        break;
                    }

                case "0":
                    await apiServ.LogoutAsync();
                    return;

                default:
                    Console.WriteLine("Некорректный выбор. Попробуйте снова.");
                    break;
            }
        }
        catch (HttpRequestException)
        {
            Console.WriteLine("Ошибка соединения с сервером");
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("Операция отменена или превышено время ожидания");
        }
        catch (InvalidOperationException ex)
        {
            Console.WriteLine($"Не удалось выполнить операцию: {ex.Message}");
        }
        catch (JsonException)
        {
            Console.WriteLine("Некорректный ответ сервера");
        }
        catch (InvalidDataException ex)
        {
            Console.WriteLine($"Ошибка обработки файла. {ex.Message}");
        }
        catch (OverflowException)
        {
            Console.WriteLine("Не удалось обработать файл. Переполнение при расчёте размера или счётчика шифрования.");
        }
        catch (UnauthorizedAccessException)
        {
            Console.WriteLine("Нет доступа к файлу или папке.");
        }
        catch (SqliteException ex)
        {
            Console.WriteLine($"Ошибка доступа к локальной базе ключей. {ex.Message}");
        }
        catch (IOException)
        {
            Console.WriteLine("Ошибка чтения или записи файла");
        }

    }
}

while (true)
{
    Console.WriteLine("1. Регистрация");
    Console.WriteLine("2. Вход");
    Console.WriteLine("0. Выход");
    Console.Write("Выберите пункт меню: ");

    var ans = Console.ReadLine();

    try
    {
        switch (ans)
        {
            case "1":
                {
                    Console.WriteLine("Введите логин");
                    var log = Console.ReadLine();

                    Console.WriteLine("Введите пароль");
                    var pas = Console.ReadLine();

                    Console.WriteLine("Повторите пароль");
                    var pas1 = Console.ReadLine();

                    if (pas != pas1)
                    {
                        Console.WriteLine("Пароли не совпали, попробуйте еще раз");
                        continue;
                    }

                    if (string.IsNullOrWhiteSpace(log) || string.IsNullOrWhiteSpace(pas))
                    {
                        Console.WriteLine("Ошибка! Поля не должны быть пустыми");
                        break;
                    }

                    var resp = await apiServ.RegisterAsync(log, pas);
                    if (resp) Console.WriteLine("Регистрация прошла успешно");
                    else Console.WriteLine("Не удалось зарегистрироваться");

                    break;
                }

            case "2":
                {
                    Console.WriteLine("Введите логин");
                    var log = Console.ReadLine();

                    Console.WriteLine("Введите пароль");
                    var pas = Console.ReadLine();

                    if (string.IsNullOrWhiteSpace(log) || string.IsNullOrWhiteSpace(pas))
                    {
                        Console.WriteLine("Ошибка! Поля не должны быть пустыми");
                        break;
                    }

                    var resp = await apiServ.LoginAsync(log, pas);

                    if (!resp)
                    {
                        Console.WriteLine("Не удалось войти в аккаунт");
                        break;
                    }
                    else Console.WriteLine("Авторизация прошла успешно");

                    await UserMenuAsync(apiServ);

                    break;
                }

            case "0":
                return;

            default:
                Console.WriteLine("Некорректный выбор. Попробуйте снова.");
                break;
        }
    }
    catch (HttpRequestException)
    {
        Console.WriteLine("Ошибка соединения с сервером.");
    }
    catch (OperationCanceledException)
    {
        Console.WriteLine("Превышено время ожидания ответа от сервера.");
    }
    catch (JsonException)
    {
        Console.WriteLine("Некорректный ответ сервера");
    }
}