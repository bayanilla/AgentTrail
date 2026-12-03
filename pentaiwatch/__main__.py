import sys

from spotter.cli import main

print("Note: PentAIWatch is now Spotter. Use `python -m spotter` from now on.", file=sys.stderr)
sys.exit(main())
