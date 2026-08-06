def lookup(path):
    # vulnerable: joins user path directly
    return os.path.join(root, path)
