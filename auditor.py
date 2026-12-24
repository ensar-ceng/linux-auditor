import os, stat
import argparse

SKIP_DIRS = {'/proc', '/sys', '/dev', '/run', '/mnt'}
DANGEROUS_SUID = {"find", "vim", "nano", "python3", "bash", "cp", "less"}
SAFE_SUID_DIRS = ("/usr/bin/", "/usr/lib/")
RISKY_SSH = {"permitrootlogin": "yes", "passwordauthentication": "yes", "permitemptypasswords": "yes"}

def is_world_writable(file_path):
    try:
        mode = os.lstat(file_path).st_mode
    except (FileNotFoundError, PermissionError):
        return False
    if stat.S_ISREG(mode):
        return bool(mode & stat.S_IWOTH)
    return False

def is_suid(file_path):
    try:
        mode = os.lstat(file_path).st_mode
    except (FileNotFoundError, PermissionError):
        return False
    if stat.S_ISREG(mode):
        return bool(mode & stat.S_ISUID)
    return False

def scan(folder):
    writable = []
    suid = []
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if os.path.join(root, d) not in SKIP_DIRS]
        for file in files:
            path = os.path.join(root, file)
            if is_world_writable(path):
                writable.append(path)
            if is_suid(path):
                suid.append(path)
    return writable, suid

def is_unusual_location(path):
    for sade_dir in SAFE_SUID_DIRS:
        if path.startswith(sade_dir):
            return False
    return True

def find_hidden_roots(passwd_path="/etc/passwd"):
    hidden_roots = []
    try:
        with open(passwd_path, "r") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) > 2 and parts[2] == "0" and parts[0] != "root":
                    hidden_roots.append(parts[0])
    except FileNotFoundError:
        print(f"File {passwd_path} not found.")
    return hidden_roots

def find_ssh_issues(ssh_config_path="/etc/ssh/sshd_config"):
    issues = []
    try:
        with open(ssh_config_path, "r") as f:
            for line in f:
                # "PermitRootLogin yes" → ["permitrootlogin", "yes"]
                parts = line.strip().lower().split()
                # Ayar adı sözlükte var mı ve değeri tehlikeli değerle aynı mı?
                if len(parts) >= 2 and RISKY_SSH.get(parts[0]) == parts[1]:
                    issues.append(f"{parts[0]} {parts[1]}")
    except (FileNotFoundError, PermissionError):
        return None
    return issues

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Scan for world-writable and SUID files.")
    parser.add_argument("-f", "--folder", help="The folder to scan.", default="/")
    parser.add_argument("--only-suid", action="store_true", help="Sadece SUID taraması")
    parser.add_argument("--only-writable", action="store_true", help="Sadece world-writable taraması")
    args = parser.parse_args()

    writable, suid = scan(args.folder)

    if not args.only_suid:
        if writable:                      
            print("World-writable files found:")
            for file in writable:
                print(file)
        else:                             
            print("No world-writable files found.")

    if not args.only_writable:
        if suid:
            print("\nSUID files found:")
            for file in suid:
                if os.path.basename(file) in DANGEROUS_SUID:
                    print(f"{file} (DANGEROUS)")
                elif is_unusual_location(file):
                    print(f"{file} (UNUSUAL LOCATION)")
                else:
                    print(file)
        else:
            print("\nNo SUID files found.")

    if not args.only_suid and not args.only_writable:
        hidden_roots = find_hidden_roots()
        if hidden_roots:
            print("\nHidden root accounts found:")
            for user in hidden_roots:
                print(user)
        else:
            print("\nNo hidden root accounts found.")

        ssh_issues = find_ssh_issues()
        if ssh_issues is None:
            print("\nSSH server config not found or not readable, skipped.")
        elif ssh_issues:
            print("\nSSH configuration issues found:")
            for issue in ssh_issues:
                print(issue)
        else:
            print("\nNo SSH configuration issues found.")
