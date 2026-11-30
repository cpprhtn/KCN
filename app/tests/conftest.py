import os
import sys

# Tests import the radar package from app/ without installing it.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
