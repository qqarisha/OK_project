using Core.Interfaces;
using System.Numerics;

public class SymmetricCipherContext
{
    private readonly ISymmetricCipher _cipher;

    private readonly EncryptionMode _encMode;

    private readonly PaddingMode _padMode;

    private readonly byte[] _iv;

    private byte[] _previousBlock;

    private long _blockIndex;

    private const int BufferSize = 64 * 1024;


    public SymmetricCipherContext(ISymmetricCipher cipher, EncryptionMode encMode, PaddingMode padMode, byte[]? iv = null)
    {
        if (cipher == null) throw new ArgumentNullException(nameof(cipher));
        if (!Enum.IsDefined(encMode)) throw new ArgumentOutOfRangeException(nameof(encMode));
        if (!Enum.IsDefined(padMode)) throw new ArgumentOutOfRangeException(nameof(padMode));

        if (encMode != EncryptionMode.ECB && (iv == null || iv.Length != cipher.BlockSizeBytes))
            throw new ArgumentException("Некорректный вектор инициализации", nameof(iv));

        bool requiresPadding = encMode == EncryptionMode.ECB ||
                               encMode == EncryptionMode.CBC ||
                               encMode == EncryptionMode.PCBC;

        if (requiresPadding && padMode == PaddingMode.None)
            throw new ArgumentException("Для данного режима необходим паддинг", nameof(padMode));

        if (!requiresPadding && padMode != PaddingMode.None)
            throw new ArgumentException("Для данного режима паддинг не требуется", nameof(padMode));

        _cipher = cipher;
        _encMode = encMode;
        _padMode = padMode;
        _iv = iv == null ? Array.Empty<byte>() : (byte[])iv.Clone();
        _previousBlock = (byte[])_iv.Clone();
        _blockIndex = 0;
    }

    private byte[] TransformBlock(byte[] input, bool encrypt)
    {
        int blockSize = _cipher.BlockSizeBytes;

        if (input == null) throw new ArgumentNullException(nameof(input));
        if (input.Length != blockSize) throw new ArgumentException("Некорректный размер блока.");

        switch (_encMode)
        {
            case EncryptionMode.ECB:
                return encrypt ? _cipher.EncryptBlock((byte[])input.Clone()) : _cipher.DecryptBlock((byte[])input.Clone());

            case EncryptionMode.CBC:
                if (encrypt)
                {
                    byte[] block = Xor(input, _previousBlock);
                    byte[] encrypted = _cipher.EncryptBlock(block);

                    _previousBlock = (byte[])encrypted.Clone();
                    return encrypted;
                }
                else
                {
                    byte[] decrypted = _cipher.DecryptBlock((byte[])input.Clone());
                    byte[] result = Xor(decrypted, _previousBlock);

                    _previousBlock = (byte[])input.Clone();
                    return result;
                }

            case EncryptionMode.PCBC:
                if (encrypt)
                {
                    byte[] block = Xor(input, _previousBlock);
                    byte[] encrypted = _cipher.EncryptBlock(block);

                    _previousBlock = Xor(input, encrypted);
                    return encrypted;
                }
                else
                {
                    byte[] decrypted = _cipher.DecryptBlock((byte[])input.Clone());
                    byte[] result = Xor(decrypted, _previousBlock);

                    _previousBlock = Xor(result, input);
                    return result;
                }

            case EncryptionMode.CFB:
                {
                    byte[] stream = _cipher.EncryptBlock((byte[])_previousBlock.Clone());
                    byte[] result = Xor(input, stream);

                    _previousBlock = encrypt ? (byte[])result.Clone() : (byte[])input.Clone();

                    return result;
                }

            case EncryptionMode.OFB:
                {
                    byte[] stream = _cipher.EncryptBlock((byte[])_previousBlock.Clone());

                    _previousBlock = (byte[])stream.Clone();

                    return Xor(input, stream);
                }

            case EncryptionMode.CTR:
                {
                    byte[] counter = CreateCounter(_blockIndex);
                    byte[] stream = _cipher.EncryptBlock(counter);

                    _blockIndex = checked(_blockIndex + 1);

                    return Xor(input, stream);
                }

            case EncryptionMode.RandomDelta:
                {
                    byte[] tag = CreateRandomDeltaTag(_blockIndex);
                    byte[] stream = _cipher.EncryptBlock(tag);

                    _blockIndex = checked(_blockIndex + 1);

                    return Xor(input, stream);
                }

            default:
                throw new ArgumentOutOfRangeException(nameof(_encMode));
        }
    }

    private async Task ProcessFullBlocksAsync(byte[] data, int length, Stream output, bool encrypt, CancellationToken cancellationToken)
    {
        int blockSize = _cipher.BlockSizeBytes;

        if (length % blockSize != 0) throw new ArgumentException("Количество данных должно быть кратно размеру блока.");

        if (length == 0) return;

        byte[] result = new byte[length];

        for (int i = 0; i < length; i += blockSize)
        {
            byte[] block = new byte[blockSize];
            Array.Copy(data, i, block, 0, blockSize);

            byte[] transformed = TransformBlock(block, encrypt);

            Array.Copy(transformed, 0, result, i, blockSize);
        }

        await output.WriteAsync(result.AsMemory(), cancellationToken);
    }

    public async Task<long> DecryptAsync(Stream input, Stream output, CancellationToken cancellationToken, long? originalLength = null)
    {
        if (input == null) throw new ArgumentNullException(nameof(input));
        if (output == null) throw new ArgumentNullException(nameof(output));
        if (!input.CanRead) throw new ArgumentException("Поток недоступен для чтения.");
        if (!output.CanWrite) throw new ArgumentException("Поток недоступен для записи.");

        if (originalLength.HasValue && originalLength.Value < 0)
            throw new ArgumentOutOfRangeException(nameof(originalLength));

        if (_padMode == PaddingMode.Zeros && !originalLength.HasValue)
            throw new ArgumentException("Для Zeros необходимо указать исходный размер файла.");

        int blockSize = _cipher.BlockSizeBytes;

        bool requiresPadding = _padMode != PaddingMode.None;

        byte[] readBuffer = new byte[BufferSize];
        byte[] pending = Array.Empty<byte>();

        int pendingCount = 0;
        long written = 0;
        long cipherLength = 0;

        while (true)
        {
            int bytesRead = await input.ReadAsync(readBuffer.AsMemory(), cancellationToken);

            if (bytesRead == 0) break;

            cipherLength = checked(cipherLength + bytesRead);

            byte[] combined = new byte[pendingCount + bytesRead];

            Array.Copy(pending, 0, combined, 0, pendingCount);
            Array.Copy(readBuffer, 0, combined, pendingCount, bytesRead);

            int fullLength = combined.Length - combined.Length % blockSize;

            int processLength = requiresPadding ? Math.Max(0, fullLength - blockSize) : fullLength;

            if (processLength > 0)
            {
                await ProcessFullBlocksAsync(combined, processLength, output, false, cancellationToken);
                written = checked(written + processLength);
            }

            pendingCount = combined.Length - processLength;

            pending = new byte[pendingCount];

            Array.Copy(combined, processLength, pending, 0, pendingCount);
        }

        if (requiresPadding)
        {
            if (pendingCount == 0 && _padMode == PaddingMode.Zeros && originalLength!.Value == 0 && cipherLength == 0)
            {
                return 0;
            }

            if (pendingCount != blockSize) throw new InvalidDataException("Некорректный размер зашифрованных данных.");

            byte[] decryptedBlock = TransformBlock(pending, false);

            if (_padMode == PaddingMode.Zeros)
            {
                long expectedCipherLength = originalLength!.Value == 0 ? 0 : checked(((originalLength.Value - 1) / blockSize + 1) * blockSize);

                if (cipherLength != expectedCipherLength) throw new InvalidDataException("Размер файла не соответствует исходному размеру.");
                long remaining = originalLength.Value - written;

                if (remaining < 0 || remaining > blockSize) throw new InvalidDataException("Некорректный исходный размер файла.");

                await output.WriteAsync(decryptedBlock.AsMemory(0, (int)remaining), cancellationToken);
                written = checked(written + remaining);
            }
            else
            {
                byte[] result = Padding.RemovePadding(decryptedBlock, blockSize, _padMode);
                await output.WriteAsync(result.AsMemory(), cancellationToken);

                written = checked(written + result.Length);
            }
        }
        else if (pendingCount > 0)
        {
            byte[] result = TransformPartialBlock(pending);

            await output.WriteAsync(result.AsMemory(), cancellationToken);

            written = checked(written + result.Length);
        }

        return written;
    }

    private byte[] TransformPartialBlock(byte[] input)
    {
        int blockSize = _cipher.BlockSizeBytes;
        if (input.Length <= 0 || input.Length >= blockSize) throw new ArgumentException("Некорректный размер неполного блока.");

        byte[] stream;

        switch (_encMode)
        {
            case EncryptionMode.CFB:
            case EncryptionMode.OFB:
                stream = _cipher.EncryptBlock((byte[])_previousBlock.Clone());
                break;

            case EncryptionMode.CTR:
                stream = _cipher.EncryptBlock(CreateCounter(_blockIndex));
                _blockIndex = checked(_blockIndex + 1);
                break;

            case EncryptionMode.RandomDelta:
                stream = _cipher.EncryptBlock(CreateRandomDeltaTag(_blockIndex));
                _blockIndex = checked(_blockIndex + 1);
                break;

            default:
                throw new InvalidOperationException("Режим не поддерживает неполные блоки.");
        }

        byte[] result = new byte[input.Length];

        for (int i = 0; i < input.Length; i++)
        {
            result[i] = (byte)(input[i] ^ stream[i]);
        }

        return result;
    }

    public async Task<long> EncryptAsync(Stream input, Stream output, CancellationToken cancellationToken)
    {
        if (input == null) throw new ArgumentNullException(nameof(input));
        if (output == null) throw new ArgumentNullException(nameof(output));
        if (!input.CanRead) throw new ArgumentException("Поток недоступен для чтения.");
        if (!output.CanWrite) throw new ArgumentException("Поток недоступен для записи.");

        int blockSize = _cipher.BlockSizeBytes;

        byte[] readBuffer = new byte[BufferSize];
        byte[] pending = Array.Empty<byte>();

        int pendingCount = 0;
        long originalLength = 0;

        while (true)
        {
            int bytesRead = await input.ReadAsync( readBuffer.AsMemory(), cancellationToken);
            if (bytesRead == 0) break;

            originalLength = checked(originalLength + bytesRead);

            byte[] combined = new byte[pendingCount + bytesRead];

            Array.Copy(pending, 0, combined, 0, pendingCount);
            Array.Copy(readBuffer, 0, combined, pendingCount, bytesRead);

            int fullLength = combined.Length - combined.Length % blockSize;

            if (fullLength > 0)
            {
                await ProcessFullBlocksAsync( combined, fullLength, output, true, cancellationToken);
            }

            pendingCount = combined.Length - fullLength;

            pending = new byte[pendingCount];

            Array.Copy(combined, fullLength, pending, 0, pendingCount);
        }

        if (_padMode != PaddingMode.None)
        {
            byte[] padded = Padding.ApplyPadding( pending, blockSize, _padMode);

            await ProcessFullBlocksAsync( padded, padded.Length, output, true, cancellationToken);
        }
        else if (pendingCount > 0)
        {
            byte[] finalBlock = TransformPartialBlock(pending);

            await output.WriteAsync(finalBlock.AsMemory(), cancellationToken);
        }

        return originalLength;
    }

    private static byte[] Xor(byte[] first, byte[] second)
    {
        if (first.Length != second.Length)
            throw new ArgumentException("Размеры блоков не совпадают.");

        byte[] result = new byte[first.Length];

        for (int i = 0; i < first.Length; i++)
        {
            result[i] = (byte)(first[i] ^ second[i]);
        }

        return result;
    }

    private byte[] CreateCounter(long blockIndex)
    {
        if (blockIndex < 0) throw new ArgumentOutOfRangeException(nameof(blockIndex));

        byte[] counter = (byte[])_iv.Clone();
        long carry = blockIndex;

        for (int i = counter.Length - 1; i >= 0 && carry > 0; i--)
        {
            long sum = counter[i] + (carry & 0xFF);

            counter[i] = (byte)(sum & 0xFF);
            carry = (carry >> 8) + (sum >> 8);
        }

        if (carry > 0) throw new OverflowException("Переполнение счётчика CTR.");

        return counter;
    }

    private byte[] CreateRandomDeltaTag(long blockIndex)
    {
        int blockSize = _cipher.BlockSizeBytes;

        if (blockSize % 2 != 0) throw new ArgumentException("Размер блока должен быть чётным.");

        int halfSize = blockSize / 2;

        byte[] counterIV = new byte[halfSize];
        byte[] delta = new byte[halfSize];

        Array.Copy(_iv, 0, counterIV, 0, halfSize);
        Array.Copy(_iv, halfSize, delta, 0, halfSize);

        BigInteger deltaValue = new BigInteger(delta, isUnsigned: true, isBigEndian: true);
        BigInteger counterValue = new BigInteger(counterIV, isUnsigned: true, isBigEndian: true);

        BigInteger modulus = BigInteger.One << (halfSize * 8);

        if (BigInteger.GreatestCommonDivisor(deltaValue, modulus) != BigInteger.One)
            throw new ArgumentException("Некорректное значение delta.");

        BigInteger currentCounter = (counterValue + blockIndex * deltaValue) % modulus;

        byte[] counterBytes = currentCounter.ToByteArray(isUnsigned: true, isBigEndian: true);

        byte[] counter = new byte[halfSize];

        if (counterBytes.Length > halfSize)
            throw new InvalidOperationException("Некорректный размер счётчика.");

        Array.Copy(counterBytes, 0, counter, halfSize - counterBytes.Length, counterBytes.Length);

        byte[] tag = new byte[blockSize];

        Array.Copy(counter, 0, tag, 0, halfSize);
        Array.Copy(delta, 0, tag, halfSize, halfSize);

        return tag;
    }
}