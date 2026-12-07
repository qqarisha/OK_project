using Core.Interfaces;
using System;

public class RC6 : ISymmetricCipher
{
    public int BlockSizeBytes { get; } = 16;

    public int KeySizeBytes { get; } = 16;

    public int WordSizeBits { get; } = 32;

    int Rounds { get; } = 20;

    private uint[] roundKeys;

    private const uint P = 0xB7E15163;

    private const uint Q = 0x9E3779B9;

    public RC6(byte[] key)
    {
        if (key == null) throw new ArgumentNullException(nameof(key), "Ключ не может быть null");
        if (key.Length != KeySizeBytes) throw new ArgumentOutOfRangeException(nameof(key), "Ключ должен быть 16 байт");

        roundKeys = KeyExpansion(key);
    }

    private uint[] KeyExpansion(byte[] key)
    {
        var L = new uint[KeySizeBytes / (WordSizeBits / 8)];
        
        for (int k = 0; k < L.Length; k++)
        {
            L[k] = (uint)key[k * 4]
                     | ((uint)key[k * 4 + 1] << 8)
                     | ((uint)key[k * 4 + 2] << 16)
                     | ((uint)key[k * 4 + 3] << 24);
        }

        var S = new uint[2 * Rounds + 4];
        S[0] = P;

        for (int k = 1; k < 2 * Rounds + 4; k++)
        {
            S[k] = unchecked(S[k - 1] + Q);
        }

        uint A = 0, B = 0;
        int i = 0, j = 0;

        int v = 3 * Math.Max(L.Length, S.Length);

        for (int s = 0; s < v; s++)
        {
            A = S[i] = RotateLeft(unchecked(S[i] + A + B), 3);
            B = L[j] = RotateLeft(unchecked(L[j] + A + B), unchecked((int)(A + B)));

            i = (i + 1) % S.Length;
            j = (j + 1) % L.Length;
        }

        return S;
    }

    private uint RotateLeft(uint a, int b)
    {
        b = b & 31;
        return (uint)((a << b) | (a >> (32 - b))); 
    }

    private uint RotateRight(uint a, int b)
    {
        b = b & 31;
        return (uint)((a >> b) | (a << (32 - b)));
    }

    public byte[] EncryptBlock(byte[] block)
    {
        if (block == null) throw new ArgumentNullException(nameof(block), "Блок не может быть null");
        if (block.Length != BlockSizeBytes) throw new ArgumentOutOfRangeException(nameof(block), "Блок должен быть 16 байт");

        var A = (uint)block[0]
                     | ((uint)block[0 + 1] << 8)
                     | ((uint)block[0 + 2] << 16)
                     | ((uint)block[0 + 3] << 24);
        var B = (uint)block[1 * 4]
                     | ((uint)block[1 * 4 + 1] << 8)
                     | ((uint)block[1 * 4 + 2] << 16)
                     | ((uint)block[1 * 4 + 3] << 24);
        var C = (uint)block[2 * 4]
                     | ((uint)block[2 * 4 + 1] << 8)
                     | ((uint)block[2 * 4 + 2] << 16)
                     | ((uint)block[2 * 4 + 3] << 24);
        var D = (uint)block[3 * 4]
                     | ((uint)block[3 * 4 + 1] << 8)
                     | ((uint)block[3 * 4 + 2] << 16)
                     | ((uint)block[3 * 4 + 3] << 24);

        B = unchecked(B + roundKeys[0]);
        D = unchecked(D + roundKeys[1]);

        for (int i = 1; i <= Rounds; i++)
        {
            uint t = RotateLeft(unchecked(B * (2 * B + 1)), (int)Math.Log2(WordSizeBits));
            uint u = RotateLeft(unchecked(D * (2 * D + 1)), (int)Math.Log2(WordSizeBits));

            A = unchecked(RotateLeft(A ^ t, (int)u) + roundKeys[2 * i]);
            C = unchecked(RotateLeft(C ^ u, (int)t) + roundKeys[2 * i + 1]);

            (A, B, C, D) = (B, C, D, A);
        }

        A = unchecked(A + roundKeys[2 * Rounds + 2]);
        C = unchecked(C + roundKeys[2 * Rounds + 3]);

        uint[] words = { A, B, C, D };
        byte[] result = new byte[BlockSizeBytes];

        for (int i = 0; i < words.Length; i++)
        {
            for (int j = 0; j < WordSizeBits / 8; j++)
            {
                result[i * 4 + j] = (byte)((words[i] >> (j * 8)) & 255);
            }
        }

        return result;
    }

    public byte[] DecryptBlock(byte[] block)
    {
        if (block == null) throw new ArgumentNullException(nameof(block), "Блок не может быть null");
        if (block.Length != BlockSizeBytes) throw new ArgumentOutOfRangeException(nameof(block), "Блок должен быть 16 байт");

        var A = (uint)block[0]
                     | ((uint)block[0 + 1] << 8)
                     | ((uint)block[0 + 2] << 16)
                     | ((uint)block[0 + 3] << 24);
        var B = (uint)block[1 * 4]
                     | ((uint)block[1 * 4 + 1] << 8)
                     | ((uint)block[1 * 4 + 2] << 16)
                     | ((uint)block[1 * 4 + 3] << 24);
        var C = (uint)block[2 * 4]
                     | ((uint)block[2 * 4 + 1] << 8)
                     | ((uint)block[2 * 4 + 2] << 16)
                     | ((uint)block[2 * 4 + 3] << 24);
        var D = (uint)block[3 * 4]
                     | ((uint)block[3 * 4 + 1] << 8)
                     | ((uint)block[3 * 4 + 2] << 16)
                     | ((uint)block[3 * 4 + 3] << 24);

        A = unchecked(A - roundKeys[2 * Rounds + 2]);
        C = unchecked(C - roundKeys[2 * Rounds + 3]);

        for (int i = Rounds; i >= 1; i--)
        {
            (A, B, C, D) = (D, A, B, C);

            uint t = RotateLeft(unchecked(B * (2 * B + 1)), (int)Math.Log2(WordSizeBits));
            uint u = RotateLeft(unchecked(D * (2 * D + 1)), (int)Math.Log2(WordSizeBits));

            A = unchecked(RotateRight(A - roundKeys[2 * i], (int)u) ^ t);
            C = unchecked(RotateRight(C - roundKeys[2 * i + 1], (int)t) ^ u);
        }

        B = unchecked(B - roundKeys[0]);
        D = unchecked(D - roundKeys[1]);

        uint[] words = { A, B, C, D };
        byte[] result = new byte[BlockSizeBytes];

        for (int i = 0; i < words.Length; i++)
        {
            for (int j = 0; j < WordSizeBits / 8; j++)
            {
                result[i * 4 + j] = (byte)((words[i] >> (j * 8)) & 255);
            }
        }

        return result;
    }
}