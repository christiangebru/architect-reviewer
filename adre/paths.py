"""Project-relative paths are always written with "/", on Windows too."""
import os


def posix_path(path):
    """`path` with "/" as the separator, so that analysis results, saved
    baselines and Git paths match whatever system they come from."""
    return path.replace(os.sep, "/")
