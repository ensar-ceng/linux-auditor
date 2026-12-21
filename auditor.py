import os, stat
import argparse

SKIP_DIRS = {'/proc', '/sys', '/dev', '/run', '/mnt'}

def is_world_writable(file_path):
    try:
        mode = os.lstat(file_path).st_mode
    except (FileNotFoundError, PermissionError):
        return False
    if stat.S_ISREG(mode):
        return bool(mode & stat.S_IWOTH)
    return False

def find_world_writable(folder):
    findings = []
    for root, dirs, files in os.walk(folder): 
        dirs[:] = [d for d in dirs if os.path.join(root, d) not in SKIP_DIRS]
        for file in files:
            if is_world_writable(os.path.join(root, file)):
                findings.append(os.path.join(root, file))
    return findings

    

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Find world-writable files in a folder.")
    parser.add_argument("-f", "--folder", help="The folder to scan for world-writable files.", default="/")
    args = parser.parse_args()
    results = find_world_writable(args.folder)
    if results:
        print("World-writable files found:")
        for file in results:
            print(file)
    else:
        print("No world-writable files found.")