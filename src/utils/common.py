import threading
import multiprocessing

SHUTDOWN_EVENT = threading.Event()
PRINT_LOCK = multiprocessing.Lock()
SENTINEL = object()
MAX_UNPACK_SIZE = 100 * 1024 * 1024