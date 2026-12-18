using RNG = System.Security.Cryptography.RandomNumberGenerator;

public static class Padding
{
    public static byte[] ApplyPadding(byte[] data, int blockSize, PaddingMode padMode)
    {
        if (blockSize <= 0) throw new ArgumentOutOfRangeException(nameof(blockSize));
        if (data == null) throw new ArgumentNullException(nameof(data));
        if (!Enum.IsDefined(padMode)) throw new ArgumentOutOfRangeException(nameof(padMode));

        if (padMode == PaddingMode.None)
        {
            return data;
        }

        var size = data.Length;
        var r = size % blockSize;
        var paddingLength = blockSize - r;

        if (padMode == PaddingMode.Zeros && r == 0) paddingLength = 0;

        byte[] result = new byte[data.Length + paddingLength];
        Array.Copy(data, 0, result, 0, data.Length);

        if (padMode == PaddingMode.Zeros)
        {
        }
        else if (padMode == PaddingMode.AnsiX923)
        {
            result[result.Length - 1] = (byte)paddingLength;
        }
        else if (padMode == PaddingMode.PKCS7)
        {
            for (int i = 0; i < paddingLength; i++)
            {
                result[data.Length + i] = (byte)paddingLength;
            }
        }
        else if (padMode == PaddingMode.ISO10126)
        {
            byte[] bytes = RNG.GetBytes(paddingLength - 1);
            Array.Copy(bytes, 0, result, data.Length, bytes.Length);
            result[result.Length - 1] = (byte)paddingLength;
        }
        return result;
    }

    public static byte[] RemovePadding(byte[] data, int blockSize, PaddingMode padMode)
    {
        if (blockSize <= 0) throw new ArgumentOutOfRangeException(nameof(blockSize));
        if (data == null) throw new ArgumentNullException(nameof(data));
        if (!Enum.IsDefined(padMode)) throw new ArgumentOutOfRangeException(nameof(padMode));

        if (padMode == PaddingMode.Zeros || padMode == PaddingMode.None)
        {
            return data;
        }

        if (data.Length <= 0) throw new InvalidDataException(nameof(data));
        if (data.Length % blockSize != 0) throw new InvalidDataException(nameof(data));

        int paddingLength = 0;

        if (padMode == PaddingMode.AnsiX923)
        {
            paddingLength = (int)data[data.Length - 1];
            if (paddingLength <= 0 || paddingLength > blockSize) throw new InvalidDataException(nameof(data));

            for (int i = data.Length - paddingLength; i < data.Length - 1; i++)
            {
                if (data[i] != (byte)0) throw new InvalidDataException(nameof(data));
            }
        }
        else if (padMode == PaddingMode.PKCS7)
        {
            paddingLength = (int)data[data.Length - 1];
            if (paddingLength <= 0 || paddingLength > blockSize) throw new InvalidDataException(nameof(data));

            for (int i = data.Length - paddingLength; i < data.Length; i++)
            {
                if (data[i] != (byte)paddingLength) throw new InvalidDataException(nameof(data));
            }
        }
        else if (padMode == PaddingMode.ISO10126)
        {
            paddingLength = (int)data[data.Length - 1];
            if (paddingLength <= 0 || paddingLength > blockSize) throw new InvalidDataException(nameof(data));
        }

        var resultLength = data.Length - paddingLength;
        byte[] result = new byte[resultLength];
        Array.Copy(data, 0, result, 0, resultLength);

        return result;

    }
}