import sys

from bt_analyzer.cli import main

# guard required: the GUI's decoder uses multiprocessing "spawn", which re-imports __main__
if __name__ == "__main__":
    sys.exit(main())
