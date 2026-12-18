using System.Security.Cryptography;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Buffers.Binary;

public class FileHeader
{
    private static readonly byte[] Magic = { 0x4F, 0x4B, 0x43, 0x46 };

    private const byte Version = 1;
    private const int FixedHeaderSize = 17;

    public const byte AlgorithmRc6 = 1;
    public const byte AlgorithmMacGuffin = 2;

    public const byte ModeEcb = (byte)EncryptionMode.ECB;
    public const byte ModeCbc = (byte)EncryptionMode.CBC;
    public const byte ModePcbc = (byte)EncryptionMode.PCBC;
    public const byte ModeCfb = (byte)EncryptionMode.CFB;
    public const byte ModeOfb = (byte)EncryptionMode.OFB;
    public const byte ModeCtr = (byte)EncryptionMode.CTR;
    public const byte ModeRandomDelta = (byte)EncryptionMode.RandomDelta;

    public const byte PaddingZeros = (byte)PaddingMode.Zeros;
    public const byte PaddingAnsiX923 = (byte)PaddingMode.AnsiX923;
    public const byte PaddingPKCS7 = (byte)PaddingMode.PKCS7;
    public const byte PaddingISO10126 = (byte)PaddingMode.ISO10126;
    public const byte PaddingNone = (byte)PaddingMode.None;

    public byte AlgorithmId { get; set; }

    public byte ModeId { get; set; }

    public byte PaddingId { get; set; }

    public byte[] IV { get; set; } = Array.Empty<byte>();

    public long? OriginalLength { get; set; }

    public static byte[] GenerateIv(EncryptionMode mode, int blockSize)
    {
        if (!Enum.IsDefined(mode)) throw new ArgumentOutOfRangeException(nameof(mode));
        if (blockSize != 8 && blockSize != 16) throw new ArgumentOutOfRangeException(nameof(blockSize));

        if (mode == EncryptionMode.ECB) return Array.Empty<byte>();

        byte[] iv = RandomNumberGenerator.GetBytes(blockSize);

        if (mode == EncryptionMode.RandomDelta) iv[^1] |= 1;

        return iv;
    }

    public static FileHeader Create(byte algorithmId, EncryptionMode mode, PaddingMode padding, byte[] iv, long originalLength)
    {
        if (iv == null) throw new ArgumentNullException(nameof(iv));
        if (originalLength < 0) throw new ArgumentOutOfRangeException(nameof(originalLength));

        var header = new FileHeader
        {
            AlgorithmId = algorithmId,
            ModeId = (byte)mode,
            PaddingId = (byte)padding,
            IV = (byte[])iv.Clone(),
            OriginalLength = padding == PaddingMode.Zeros ? originalLength : null
        };

        header.Validate();

        return header;
    }

    public async Task WriteAsync(Stream output, CancellationToken cancellationToken)
    {
        if (output == null) throw new ArgumentNullException(nameof(output));
        if (!output.CanWrite) throw new ArgumentException("Поток недоступен для записи.");

        Validate();

        byte[] header = new byte[FixedHeaderSize + IV.Length];

        Array.Copy(Magic, 0, header, 0, Magic.Length);

        header[4] = Version;
        header[5] = AlgorithmId;
        header[6] = ModeId;
        header[7] = PaddingId;
        header[8] = (byte)IV.Length;

        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(9, 8), OriginalLength ?? -1);

        Array.Copy(IV, 0, header, FixedHeaderSize, IV.Length);

        await output.WriteAsync(header.AsMemory(), cancellationToken);
    }

    public static async Task<FileHeader> ReadAsync(Stream input, CancellationToken cancellationToken)
    {
        if (input == null) throw new ArgumentNullException(nameof(input));
        if (!input.CanRead) throw new ArgumentException("Поток недоступен для чтения.");

        byte[] header = new byte[FixedHeaderSize];

        await ReadExactlyAsync(input, header, cancellationToken);

        if (!header.AsSpan(0, 4).SequenceEqual(Magic)) throw new InvalidDataException("Неверная сигнатура файла.");
        if (header[4] != Version) throw new InvalidDataException("Неподдерживаемая версия формата.");

        byte ivLength = header[8];
        if (ivLength > 16) throw new InvalidDataException("Некорректная длина IV.");

        long originalLength = BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(9, 8));

        if (originalLength < -1) throw new InvalidDataException("Некорректный исходный размер файла.");

        byte[] iv = new byte[ivLength];

        await ReadExactlyAsync(input, iv, cancellationToken);

        var result = new FileHeader
        {
            AlgorithmId = header[5],
            ModeId = header[6],
            PaddingId = header[7],
            IV = iv,
            OriginalLength = originalLength == -1 ? null : originalLength
        };

        result.Validate();

        return result;
    }

    private void Validate()
    {
        if (AlgorithmId != AlgorithmRc6 && AlgorithmId != AlgorithmMacGuffin) throw new InvalidDataException("Неизвестный алгоритм.");

        if (!Enum.IsDefined((EncryptionMode)ModeId)) throw new InvalidDataException("Неизвестный режим шифрования.");

        if (!Enum.IsDefined((PaddingMode)PaddingId)) throw new InvalidDataException("Неизвестная схема набивки.");
        if (IV == null) throw new InvalidDataException("Отсутствует IV.");

        int blockSize = AlgorithmId == AlgorithmRc6 ? 16 : 8;

        if (ModeId == ModeEcb)
        {
            if (IV.Length != 0)
                throw new InvalidDataException("ECB не использует IV.");
        }
        else if (IV.Length != blockSize)
        {
            throw new InvalidDataException("Некорректная длина IV.");
        }

        bool requiresPadding = ModeId == ModeEcb ||
                               ModeId == ModeCbc ||
                               ModeId == ModePcbc;

        if (requiresPadding && PaddingId == PaddingNone) throw new InvalidDataException("Для данного режима необходим паддинг.");

        if (!requiresPadding && PaddingId != PaddingNone) throw new InvalidDataException("Для данного режима паддинг не требуется.");

        if (PaddingId == PaddingZeros && !OriginalLength.HasValue) throw new InvalidDataException("Не указан исходный размер файла.");

        if (PaddingId != PaddingZeros && OriginalLength.HasValue) throw new InvalidDataException("Исходный размер не должен присутствовать.");

        if (OriginalLength.HasValue && OriginalLength.Value < 0) throw new InvalidDataException("Некорректный исходный размер.");

        if (ModeId == ModeRandomDelta && (IV[IV.Length - 1] & 1) == 0) throw new InvalidDataException("Некорректное значение delta.");
    }

    private static async Task ReadExactlyAsync( Stream input, byte[] buffer, CancellationToken cancellationToken)
    {
        int offset = 0;

        while (offset < buffer.Length)
        {
            int bytesRead = await input.ReadAsync(buffer.AsMemory(offset), cancellationToken);
            if (bytesRead == 0) throw new EndOfStreamException("Заголовок файла повреждён.");

            offset += bytesRead;
        }
    }
}
