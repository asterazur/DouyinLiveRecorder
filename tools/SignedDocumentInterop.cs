// Standalone .NET Framework test harness, NOT the production GUI verifier.
// Public keys and vectors are provided by the local Python test driver.
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

internal static class SignedDocumentInterop
{
    private static readonly byte[] Magic = { 0x44, 0x4c, 0x52, 0x53, 0x49, 0x47, 1 };
    private const int HeaderSize = 11;
    private const int SignatureSize = 384;
    private const int MaxPayload = 16 * 1024 * 1024;

    private static RSAParameters ReadPublic(string path)
    {
        string[] lines = File.ReadAllLines(path);
        if (lines.Length != 2)
            throw new InvalidDataException("Invalid test public key");
        RSAParameters key = new RSAParameters();
        key.Modulus = Convert.FromBase64String(lines[0]);
        key.Exponent = Convert.FromBase64String(lines[1]);
        if (key.Modulus.Length != 384 || (key.Modulus[0] & 128) == 0 ||
            key.Exponent.Length != 3 || key.Exponent[0] != 1 ||
            key.Exponent[1] != 0 || key.Exponent[2] != 1)
            throw new InvalidDataException("Unexpected test RSA parameters");
        return key;
    }

    private static bool Authenticate(byte[] doc, RSA rsa, out byte[] payload)
    {
        payload = null;
        if (doc.Length < HeaderSize + 1 + SignatureSize ||
            doc.Length > HeaderSize + MaxPayload + SignatureSize)
            return false;
        for (int i = 0; i < Magic.Length; i++)
            if (doc[i] != Magic[i])
                return false;
        uint length = ((uint)doc[7] << 24) | ((uint)doc[8] << 16) |
                      ((uint)doc[9] << 8) | doc[10];
        if (length == 0 || length > MaxPayload ||
            doc.Length != HeaderSize + (int)length + SignatureSize)
            return false;
        int end = HeaderSize + (int)length;
        byte[] signed = new byte[end];
        byte[] signature = new byte[SignatureSize];
        Buffer.BlockCopy(doc, 0, signed, 0, end);
        Buffer.BlockCopy(doc, end, signature, 0, SignatureSize);
        if (!rsa.VerifyData(signed, signature, HashAlgorithmName.SHA256,
                            RSASignaturePadding.Pkcs1))
            return false;
        byte[] data = new byte[(int)length];
        Buffer.BlockCopy(doc, HeaderSize, data, 0, data.Length);
        try
        {
            // Validate encoding only. Strict JSON/schema checks belong to
            // the subsequent production implementation.
            new UTF8Encoding(false, true).GetString(data);
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
        payload = data;
        return true;
    }

    private static bool EqualBytes(byte[] a, byte[] b)
    {
        if (a == null || b == null || a.Length != b.Length)
            return false;
        for (int i = 0; i < a.Length; i++)
            if (a[i] != b[i])
                return false;
        return true;
    }

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length != 1 || !Environment.Is64BitProcess)
                throw new InvalidOperationException("Expected x64 harness and test directory.");
            int release;
            using (RegistryKey hklm = RegistryKey.OpenBaseKey(
                RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey full = hklm.OpenSubKey(
                @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"))
            {
                release = full == null ? 0 : Convert.ToInt32(full.GetValue("Release", 0));
            }
            Console.WriteLine(".NET Framework Release={0}; CLR={1}; x64={2}",
                release, Environment.Version, Environment.Is64BitProcess);
            if (release < 528040)
                throw new InvalidOperationException("Requires .NET Framework 4.8 or newer.");
            string work = args[0];
            int passed = 0;
            string[] rows = File.ReadAllLines(Path.Combine(work, "vectors.tsv"));
            using (RSA dlr = RSA.Create())
            using (RSA ui = RSA.Create())
            {
                // Do not persist test provider key containers.
                RSACryptoServiceProvider dlrCsp = dlr as RSACryptoServiceProvider;
                RSACryptoServiceProvider uiCsp = ui as RSACryptoServiceProvider;
                if (dlrCsp != null) dlrCsp.PersistKeyInCsp = false;
                if (uiCsp != null) uiCsp.PersistKeyInCsp = false;
                dlr.ImportParameters(ReadPublic(Path.Combine(work, "dlr.public")));
                ui.ImportParameters(ReadPublic(Path.Combine(work, "ui.public")));
                Console.WriteLine("RSA provider: {0}; key size: {1}", dlr.GetType().FullName, dlr.KeySize);
                foreach (string row in rows)
                {
                    string[] parts = row.Split('\t');
                    if (parts.Length != 3 ||
                        (parts[1] != "dlr" && parts[1] != "ui") ||
                        (parts[2] != "0" && parts[2] != "1"))
                        throw new InvalidDataException("Malformed fixture row");
                    bool expected = parts[2] == "1";
                    byte[] data;
                    bool actual = Authenticate(File.ReadAllBytes(Path.Combine(work, parts[0] + ".dat")),
                        parts[1] == "dlr" ? dlr : ui, out data);
                    if (actual != expected || (expected && !EqualBytes(data,
                        File.ReadAllBytes(Path.Combine(work, parts[0] + ".payload")))))
                        throw new InvalidDataException("Vector failed: " + parts[0]);
                    Console.WriteLine("PASS {0}: {1}", parts[0], actual ? "accepted" : "rejected");
                    passed++;
                }
            }
            if (passed != 14)
                throw new InvalidDataException("Unexpected vector count");
            Console.WriteLine("C# signature interoperability: {0}/{1} PASS", passed, rows.Length);
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }
    }
}
