import threading
import multiprocessing

SHUTDOWN_EVENT = multiprocessing.Event()
PRINT_LOCK = multiprocessing.Lock()
SENTINEL = object()
MAX_UNPACK_SIZE = 100 * 1024 * 1024