"""Test runner script that handles path setup."""
import sys
import os

# Add the project root to path
project_root = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, project_root)

import asyncio
import pytest

if __name__ == "__main__":
    # Run pytest with the tests directory
    sys.exit(pytest.main(["-v", "tests/"]))
