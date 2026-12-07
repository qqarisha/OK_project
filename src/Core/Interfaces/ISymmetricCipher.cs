namespace Core.Interfaces;

public interface ISymmetricCipher
{
    int BlockSizeBytes { get; }

    int KeySizeBytes { get; }

    byte[] EncryptBlock(byte[] block);

    byte[] DecryptBlock(byte[] block);
}