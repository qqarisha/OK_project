
using Core.Interfaces;
using System.Security.Cryptography;

public class FileCryptoService
{
    public async Task<byte[]> EncryptAsync(Stream input, Stream output, byte algorithmId, EncryptionMode mode, PaddingMode padding, long originalLength, CancellationToken cancellationToken = default)
    {
        if (input == null) throw new ArgumentNullException(nameof(input));
        if (output == null) throw new ArgumentNullException(nameof(output));
        if (!input.CanRead) throw new ArgumentException("Поток недоступен для чтения.");
        if (!output.CanWrite) throw new ArgumentException("Поток недоступен для записи.");
        if (originalLength < 0) throw new ArgumentOutOfRangeException(nameof(originalLength));

        byte[] key = RandomNumberGenerator.GetBytes(16);

        ISymmetricCipher cipher = CreateCipher(algorithmId, key);

        byte[] iv = FileHeader.GenerateIv(mode, cipher.BlockSizeBytes);

        var header = FileHeader.Create(algorithmId, mode, padding, iv, originalLength);

        var context = new SymmetricCipherContext(cipher, mode, padding, iv);

        await header.WriteAsync(output, cancellationToken);

        long processedLength = await context.EncryptAsync(input, output, cancellationToken);
        if (processedLength != originalLength) throw new InvalidDataException("Размер исходного файла изменился во время шифрования.");

        return key;
    }

    public async Task<FileHeader> DecryptAsync(Stream input, Stream output, byte[] key, CancellationToken cancellationToken = default)
    {
        if (input == null) throw new ArgumentNullException(nameof(input));
        if (output == null) throw new ArgumentNullException(nameof(output));
        if (key == null || key.Length != 16) throw new ArgumentException("Ключ должен иметь длину 128 бит.", nameof(key));
        if (!input.CanRead) throw new ArgumentException("Поток недоступен для чтения.");
        if (!output.CanWrite) throw new ArgumentException("Поток недоступен для записи.");

        FileHeader header = await FileHeader.ReadAsync(input, cancellationToken);

        ISymmetricCipher cipher = CreateCipher(header.AlgorithmId, key);

        var context = new SymmetricCipherContext(cipher, (EncryptionMode)header.ModeId, (PaddingMode)header.PaddingId, header.IV);

        long decryptedLength = await context.DecryptAsync(input, output, cancellationToken, header.OriginalLength);

        if (header.OriginalLength.HasValue && decryptedLength != header.OriginalLength.Value)
            throw new InvalidDataException("Размер расшифрованного файла не совпадает с исходным.");

        return header;
    }

    private static ISymmetricCipher CreateCipher(byte algorithmId, byte[] key)
    {
        return algorithmId switch
        {
            FileHeader.AlgorithmRc6 => new RC6(key),
            FileHeader.AlgorithmMacGuffin => new MacGuffin(key),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithmId), "Неизвестный алгоритм.")
        };
    }
}
