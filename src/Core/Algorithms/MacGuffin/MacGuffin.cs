using Core.Interfaces;

public class MacGuffin: ISymmetricCipher
{
    private static readonly int[,] inputPermutation =
    {
        { 2,  5,  6,  9,  11, 13 },
        { 1,  4,  7,  10, 8,  14 },
        { 3,  6,  8,  13, 0,  15 },
        { 12, 14, 1,  2,  4,  10 },
        { 0,  10, 3,  14, 6,  12 },
        { 7,  8,  12, 15, 1,  5  },
        { 9,  15, 5,  11, 2,  7  },
        { 11, 13, 0,  4,  3,  9  }
    };

    private static readonly int[,] outputPermutation =
    {
        { 0,  1  },
        { 2,  3  },
        { 4,  5  },
        { 6,  7  },
        { 8,  9  },
        { 10, 11 },
        { 12, 13 },
        { 14, 15 }
    };

    private static readonly byte[,] sBoxes =
    {
        {
            2, 0, 0, 3, 3, 1, 1, 0, 0, 2, 3, 0, 3, 3, 2, 1,
            1, 2, 2, 0, 0, 2, 2, 3, 1, 3, 3, 1, 0, 1, 1, 2,
            0, 3, 1, 2, 2, 2, 2, 0, 3, 0, 0, 3, 0, 1, 3, 1,
            3, 1, 2, 3, 3, 1, 1, 2, 1, 2, 2, 0, 1, 0, 0, 3
        },
        {
            3, 1, 1, 3, 2, 0, 2, 1, 0, 3, 3, 0, 1, 2, 0, 2,
            3, 2, 1, 0, 0, 1, 3, 2, 2, 0, 0, 3, 1, 3, 2, 1,
            0, 3, 2, 2, 1, 2, 3, 1, 2, 1, 0, 3, 3, 0, 1, 0,
            1, 3, 2, 0, 2, 1, 0, 2, 3, 0, 1, 1, 0, 2, 3, 3
        },
        {
            2, 3, 0, 1, 3, 0, 2, 3, 0, 1, 1, 0, 3, 0, 1, 2,
            1, 0, 3, 2, 2, 1, 1, 2, 3, 2, 0, 3, 0, 3, 2, 1,
            3, 1, 0, 2, 0, 3, 3, 0, 2, 0, 3, 3, 1, 2, 0, 1,
            3, 0, 1, 3, 0, 2, 2, 1, 1, 3, 2, 1, 2, 0, 1, 2
        },
        {
            1, 3, 3, 2, 2, 3, 1, 1, 0, 0, 0, 3, 3, 0, 2, 1,
            1, 0, 0, 1, 2, 0, 1, 2, 3, 1, 2, 2, 0, 2, 3, 3,
            2, 1, 0, 3, 3, 0, 0, 0, 2, 2, 3, 1, 1, 3, 3, 2,
            3, 3, 1, 0, 1, 1, 2, 3, 1, 2, 0, 1, 2, 0, 0, 2
        },
        {
            0, 2, 2, 3, 0, 0, 1, 2, 1, 0, 2, 1, 3, 3, 0, 1,
            2, 1, 1, 0, 1, 3, 3, 2, 3, 1, 0, 3, 2, 2, 3, 0,
            0, 3, 0, 2, 1, 2, 3, 1, 2, 1, 3, 2, 1, 0, 2, 3,
            3, 0, 3, 3, 2, 0, 1, 3, 0, 2, 1, 0, 0, 1, 2, 1
        },
        {
            2, 2, 1, 3, 2, 0, 3, 0, 3, 1, 0, 2, 0, 3, 2, 1,
            0, 0, 3, 1, 1, 3, 0, 2, 2, 0, 1, 3, 1, 1, 3, 2,
            3, 0, 2, 1, 3, 0, 1, 2, 0, 3, 2, 1, 2, 3, 1, 2,
            1, 3, 0, 2, 0, 1, 2, 1, 1, 0, 3, 0, 3, 2, 0, 3
        },
        {
            0, 3, 3, 0, 0, 3, 2, 1, 3, 0, 0, 3, 2, 1, 3, 2,
            1, 2, 2, 1, 3, 1, 1, 2, 1, 0, 2, 3, 0, 2, 1, 0,
            1, 0, 0, 3, 3, 3, 3, 2, 2, 1, 1, 0, 1, 2, 2, 1,
            2, 3, 3, 1, 0, 0, 2, 3, 0, 2, 1, 0, 3, 1, 0, 2
        },
        {
            3, 1, 0, 3, 2, 3, 0, 2, 0, 2, 3, 1, 3, 1, 1, 0,
            2, 2, 3, 1, 1, 0, 2, 3, 1, 0, 0, 2, 2, 3, 1, 0,
            1, 0, 3, 1, 0, 2, 1, 1, 3, 0, 2, 2, 2, 2, 0, 3,
            0, 3, 0, 2, 2, 3, 3, 0, 3, 1, 1, 1, 1, 0, 2, 3
        }
    };

    public int BlockSizeBytes { get; } = 8;

    public int KeySizeBytes { get; } = 16;

    private ushort[,] roundKeys;

    public MacGuffin(byte[] key)
    {
        if (key == null) throw new ArgumentNullException(nameof(key), "Ключ не может быть null");
        if (key.Length != KeySizeBytes) throw new ArgumentOutOfRangeException(nameof(key), "Ключ должен быть 16 байт");

        roundKeys = KeyExpansion(key);
    }

    private ushort RoundFunction(ushort a, ushort b, ushort c, int i, ushort[,] keys)
    {
        ushort t = 0;
        byte res;

        a ^= keys[i, 0];
        b ^= keys[i, 1];
        c ^= keys[i, 2];

        for (int j = 0; j < 8; j++)
        {
            var bit0 = (a >> inputPermutation[j, 0]) & 1;
            var bit1 = (a >> inputPermutation[j, 1]) & 1;
            var bit2 = (b >> inputPermutation[j, 2]) & 1;
            var bit3 = (b >> inputPermutation[j, 3]) & 1;
            var bit4 = (c >> inputPermutation[j, 4]) & 1;
            var bit5 = (c >> inputPermutation[j, 5]) & 1;

            var ind = (bit5 << 5) | (bit4 << 4) | (bit3 << 3) | (bit2 << 2) | (bit1 << 1) | bit0;
            res = sBoxes[j, ind];

            t |= (ushort)((res & 1) << outputPermutation[j, 0]);
            t |= (ushort)(((res >> 1) & 1) << outputPermutation[j, 1]);
        }

        return t;
    }

    private byte[] EncryptBlockInternal(byte[] block, ushort[,] keys)
    {
        ushort left = (ushort)((block[1] << 8) | block[0]);
        ushort a = (ushort)((block[3] << 8) | block[2]);
        ushort b = (ushort)((block[5] << 8) | block[4]);
        ushort c = (ushort)((block[7] << 8) | block[6]);

        var res = new byte[8];

        for (int i = 0; i < 32; i++)
        {
            var t = RoundFunction(a, b, c, i, keys);
            left ^= t;
            (left, a, b, c) = (a, b, c, left);
        }

        res[0] = (byte)(left & 0xFF);
        res[1] = (byte)(left >> 8);
        res[2] = (byte)(a & 0xFF);
        res[3] = (byte)(a >> 8);
        res[4] = (byte)(b & 0xFF);
        res[5] = (byte)(b >> 8);
        res[6] = (byte)(c & 0xFF);
        res[7] = (byte)(c >> 8);

        return res;
    }

    private ushort[,] KeyExpansion(byte[] k)
    {
        var keys = new ushort[32, 3];
        var firstHalf = k[0..8];

        for (int h = 0; h < 32; h++)
        {
            firstHalf = EncryptBlockInternal(firstHalf, keys);

            ushort left = (ushort)((firstHalf[1] << 8) | firstHalf[0]);
            ushort a = (ushort)((firstHalf[3] << 8) | firstHalf[2]);
            ushort b = (ushort)((firstHalf[5] << 8) | firstHalf[4]);

            keys[h, 0] = left;
            keys[h, 1] = a;
            keys[h, 2] = b;
        }

        var secondHalf = k[8..16];
        for (int h = 0; h < 32; h++)
        {
            secondHalf = EncryptBlockInternal(secondHalf, keys);

            ushort left = (ushort)((secondHalf[1] << 8) | secondHalf[0]);
            ushort a = (ushort)((secondHalf[3] << 8) | secondHalf[2]);
            ushort b = (ushort)((secondHalf[5] << 8) | secondHalf[4]);

            keys[h, 0] ^= left;
            keys[h, 1] ^= a;
            keys[h, 2] ^= b;
        }

        return keys;
    }

    public byte[] EncryptBlock(byte[] block)
    {
        if (block == null) throw new ArgumentNullException(nameof(block), "Блок не может быть null");
        if (block.Length != BlockSizeBytes) throw new ArgumentOutOfRangeException(nameof(block), "Блок должен быть 8 байт");

        return EncryptBlockInternal(block, roundKeys);
    }

    public byte[] DecryptBlock(byte[] block)
    {
        if (block == null) throw new ArgumentNullException(nameof(block), "Блок не может быть null");
        if (block.Length != BlockSizeBytes) throw new ArgumentOutOfRangeException(nameof(block), "Блок должен быть 8 байт");

        ushort left = (ushort)((block[1] << 8) | block[0]);
        ushort a = (ushort)((block[3] << 8) | block[2]);
        ushort b = (ushort)((block[5] << 8) | block[4]);
        ushort c = (ushort)((block[7] << 8) | block[6]);

        var res = new byte[8];

        for (int i = 31; i >= 0; i--)
        {
            (left, a, b, c) = (c, left, a, b);
            var t = RoundFunction(a, b, c, i, roundKeys);
            left ^= t;
        }

        res[0] = (byte)(left & 0xFF);
        res[1] = (byte)(left >> 8);
        res[2] = (byte)(a & 0xFF);
        res[3] = (byte)(a >> 8);
        res[4] = (byte)(b & 0xFF);
        res[5] = (byte)(b >> 8);
        res[6] = (byte)(c & 0xFF);
        res[7] = (byte)(c >> 8);

        return res;
    }
}