using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Easy1Masterdata
{ 
    public static class Program
    {
        static void Main(string[] args)
        {
            Console.WriteLine("Text to encrypt");
            string? TextToEncrypt = Console.ReadLine();
            if (string.IsNullOrEmpty(TextToEncrypt))
            {
                Console.WriteLine("Error: Text to encrypt cannot be null or empty.");
                return;
            }

            Console.WriteLine("Key to encrypt");
            string? EncryptionKey = Console.ReadLine();
            if (string.IsNullOrEmpty(EncryptionKey))
            {
                Console.WriteLine("Error: Encryption key cannot be null or empty.");
                return;
            }

            string EncryptedData;
            string IV;
            (EncryptedData, IV) = Encrypt(TextToEncrypt, EncryptionKey);
            Console.WriteLine($"Encrypted data: {EncryptedData}");
            Console.WriteLine($"IV: {IV}");

            Console.WriteLine("Text to decrypt");
            string? TextToDecrypt = Console.ReadLine();
            if (string.IsNullOrEmpty(TextToDecrypt))
            {
                Console.WriteLine("Error: Text to decrypt cannot be null or empty.");
                return;
            }

            try
            {
                string decryptedText = Decrypt(TextToDecrypt, IV, EncryptionKey);
                Console.WriteLine($"Decrypted text: {decryptedText}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Decryption failed: {ex.Message}");
            }
        }

        public static (string EncryptedData, string IV) Encrypt(string plainText, string key)
        {
            using Aes aesAlg = Aes.Create();
            aesAlg.Key = DeriveKey(key, aesAlg.KeySize / 8); // b.v. 256-bit sleutel
            aesAlg.GenerateIV();

            ICryptoTransform encryptor = aesAlg.CreateEncryptor(aesAlg.Key, aesAlg.IV);
            using MemoryStream msEncrypt = new();
            using CryptoStream csEncrypt = new(msEncrypt, encryptor, CryptoStreamMode.Write);
            using (StreamWriter swEncrypt = new(csEncrypt))
            {
                swEncrypt.Write(plainText);
            }

            return (
                Convert.ToBase64String(msEncrypt.ToArray()),
                Convert.ToBase64String(aesAlg.IV)
            );
        }

        public static string Decrypt(string encryptedText, string ivBase64, string key)
        {
            using Aes aesAlg = Aes.Create();
            aesAlg.Key = DeriveKey(key, aesAlg.KeySize / 8);
            aesAlg.IV = Convert.FromBase64String(ivBase64);

            ICryptoTransform decryptor = aesAlg.CreateDecryptor(aesAlg.Key, aesAlg.IV);
            using MemoryStream msDecrypt = new(Convert.FromBase64String(encryptedText));
            using CryptoStream csDecrypt = new(msDecrypt, decryptor, CryptoStreamMode.Read);
            using StreamReader srDecrypt = new(csDecrypt);

            return srDecrypt.ReadToEnd();
        }

        private static byte[] DeriveKey(string passphrase, int keySize)
        {
            using var sha256 = SHA256.Create();
            byte[] key = sha256.ComputeHash(Encoding.UTF8.GetBytes(passphrase));
            Array.Resize(ref key, keySize); // Aangepast op AES-key size
            return key;
        }
    }
}