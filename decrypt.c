#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <openssl/evp.h>

#define EXTENSION ".kxhaqwsx"
#define BUFFER_SIZE 4096
#define KEY_SIZE 32
#define IV_SIZE 16


static unsigned char key[KEY_SIZE] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
};

static unsigned char iv[IV_SIZE] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};


int is_system_path(const char *filepath) {
    const char *system_paths[] = {
        
        "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
        "/usr/local/bin/", "/usr/local/sbin/",
        
        "/lib/", "/lib64/", "/lib32/",
        "/usr/lib/", "/usr/lib64/", "/usr/lib32/",
        
        "/sys/", "/proc/", "/dev/",
        
        "/boot/",
        
        "/run/", "/var/run/",
        
        "/usr/share/fonts/", "/usr/local/share/fonts/",
        "/etc/fonts/",
        
        "/etc/pam.d/", "/etc/ssh/", "/etc/security/",
        "/etc/systemd/",
        
        "/usr/lib/vmware-tools/", "/usr/bin/vmware-tools/",
        "/opt/VBoxGuestAdditions/", "/usr/lib/VBoxGuestAdditions/",
        "/usr/libexec/qemu-ga/", "/usr/lib/qemu/",
        "/usr/share/vmware-tools/", "/usr/local/lib/vmware-tools/"
    };
    
    size_t paths_count = sizeof(system_paths) / sizeof(system_paths[0]);
    for (size_t i = 0; i < paths_count; i++) {
        if (strncmp(filepath, system_paths[i], strlen(system_paths[i])) == 0) {
            return 1;
        }
    }
    
    return 0;
}


int is_encrypted_file(const char *filepath) {
    const char *ext = strrchr(filepath, '.');
    if (ext && strcmp(ext, EXTENSION) == 0) {
        return 1;
    }
    return 0;
}


int decrypt_file(const char *filepath) {
    FILE *infile, *outfile;
    char outpath[1024];
    unsigned char inbuf[BUFFER_SIZE];
    unsigned char outbuf[BUFFER_SIZE + EVP_CIPHER_block_size(EVP_aes_256_cbc())];
    int bytes_read, outlen, final_len;
    struct stat file_stat;
    mode_t original_mode = 0;
    int is_root = (geteuid() == 0);  
    
    EVP_CIPHER_CTX *ctx;
    
    
    if (!is_encrypted_file(filepath)) {
        return -1;  
    }
    
    
    if (stat(filepath, &file_stat) == -1) {
        return -1;  
    }
    
    
    if (is_root) {
        original_mode = file_stat.st_mode;  
        
        if (chmod(filepath, original_mode | S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH) == -1) {
            
        }
    }
    
    
    size_t len = strlen(filepath) - strlen(EXTENSION);
    if (len >= sizeof(outpath)) {
        printf("路径过长\n");
        
        if (is_root && original_mode != 0) {
            chmod(filepath, original_mode);
        }
        return -1;
    }
    memcpy(outpath, filepath, len);
    outpath[len] = '\0';
    
    
    infile = fopen(filepath, "rb");
    if (!infile) {
        
        if (is_root && original_mode != 0) {
            chmod(filepath, original_mode);
        }
        return -1;  
    }
    
    
    outfile = fopen(outpath, "wb");
    if (!outfile) {
        fclose(infile);
        
        if (is_root && original_mode != 0) {
            chmod(filepath, original_mode);
        }
        return -1;  
    }
    
    
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fclose(infile);
        fclose(outfile);
        unlink(outpath);
        
        if (is_root && original_mode != 0) {
            chmod(filepath, original_mode);
        }
        return -1;
    }
    
    
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        fclose(infile);
        fclose(outfile);
        unlink(outpath);
        
        if (is_root && original_mode != 0) {
            chmod(filepath, original_mode);
        }
        return -1;
    }
    
    
    while ((bytes_read = fread(inbuf, 1, BUFFER_SIZE, infile)) > 0) {
        if (EVP_DecryptUpdate(ctx, outbuf, &outlen, inbuf, bytes_read) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            fclose(infile);
            fclose(outfile);
            unlink(outpath);
            
            if (is_root && original_mode != 0) {
                chmod(filepath, original_mode);
            }
            return -1;
        }
        fwrite(outbuf, 1, outlen, outfile);
    }
    
    
    if (EVP_DecryptFinal_ex(ctx, outbuf, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        fclose(infile);
        fclose(outfile);
        unlink(outpath);
        
        if (is_root && original_mode != 0) {
            chmod(filepath, original_mode);
        }
        printf("解密失败: %s (可能是密钥错误或文件损坏)\n", filepath);
        return -1;
    }
    fwrite(outbuf, 1, final_len, outfile);
    
    
    EVP_CIPHER_CTX_free(ctx);
    fclose(infile);
    fclose(outfile);
    
    
    if (is_root && original_mode != 0) {
        
        chmod(filepath, 0666);
    }
    if (unlink(filepath) == -1 && is_root) {
        
        chmod(filepath, 0666);
        unlink(filepath);
    }
    
    printf("已解密: %s -> %s\n", filepath, outpath);
    return 0;
}


void decrypt_directory(const char *dirpath) {
    DIR *dir;
    struct dirent *entry;
    struct stat statbuf;
    char path[1024];
    
    if (!(dir = opendir(dirpath))) {
        return;
    }
    
    while ((entry = readdir(dir)) != NULL) {
        
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        
        snprintf(path, sizeof(path), "%s/%s", dirpath, entry->d_name);
        
        if (stat(path, &statbuf) == -1) {
            continue;
        }
        
        if (S_ISDIR(statbuf.st_mode)) {
            
            if (!is_system_path(path)) {
                decrypt_directory(path);
            }
        } else if (S_ISREG(statbuf.st_mode)) {
            
            if (is_encrypted_file(path)) {
                decrypt_file(path);
            }
            
        }
    }
    
    closedir(dir);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("用法: %s <文件或目录路径> [路径2] [路径3] ...\n", argv[0]);
        printf("示例: %s /tmp/test.txt.kxhaqwsx\n", argv[0]);
        printf("示例: %s /home /etc /root\n", argv[0]);
        printf("示例: %s /*\n", argv[0]);
        return 1;
    }
    
    int success_count = 0;
    int fail_count = 0;
    
    
    for (int arg_idx = 1; arg_idx < argc; arg_idx++) {
        struct stat statbuf;
        if (stat(argv[arg_idx], &statbuf) == -1) {
            fprintf(stderr, "警告: 无法访问路径 %s: ", argv[arg_idx]);
            perror("");
            continue;
        }
        
        if (S_ISDIR(statbuf.st_mode)) {
            printf("开始解密目录: %s\n", argv[arg_idx]);
            decrypt_directory(argv[arg_idx]);
        } else if (S_ISREG(statbuf.st_mode)) {
            
            if (is_encrypted_file(argv[arg_idx])) {
                if (decrypt_file(argv[arg_idx]) == 0) {
                    success_count++;
                } else {
                    fail_count++;
                }
            }
            
        } else {
            printf("跳过不支持的文件类型: %s\n", argv[arg_idx]);
        }
    }
    
    printf("\n解密完成！成功: %d, 失败: %d\n", success_count, fail_count);
    return (fail_count > 0) ? 1 : 0;
}

