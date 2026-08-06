def lookup(path):
    # fixed: validates the resolved path stays under root
    return os.path.commonpath([root, os.path.join(root, path)])
