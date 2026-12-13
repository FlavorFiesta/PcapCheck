"""Replace a saved document only after its complete new contents are closed."""
import os
from pathlib import Path
import tempfile


def atomic_save(path, data):
    target = Path(path).absolute()
    fd, temporary = tempfile.mkstemp(prefix='.' + target.name + '.', suffix='.tmp', dir=target.parent)
    try:
        stream = os.fdopen(fd, 'wb')
        fd = None  # stream now owns the descriptor, including on write failure.
        with stream:
            if stream.write(data) != len(data):
                raise OSError('incomplete_write')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
