import os
from typing import Generator, Optional, Dict, Any, Union
import pandas as pd


class DatasetLoaderError(Exception):
    """Custom exception raised when dataset loading or validation fails."""
    pass


class DatasetLoader:
    """
    Safely verifies, loads, and reads network traffic datasets.
    Implements path traversal protection and chunked file processing.
    """

    ALLOWED_EXTENSIONS = {".csv"}
    DEFAULT_CHUNK_SIZE = 10000

    def __init__(self, allowed_base_dirs: Optional[list[str]] = None):
        if allowed_base_dirs is None:
            # By default allow current working directory data folders
            self.allowed_base_dirs = [
                os.path.abspath("data"),
                os.path.abspath("../data"),
                os.path.abspath("../../data"),
                os.path.abspath("backend/data"),
            ]
        else:
            self.allowed_base_dirs = [os.path.abspath(d) for d in allowed_base_dirs]

    def validate_file_path(self, file_path: str) -> str:
        """
        Ensures the target file exists, has a permitted extension,
        and does not escape approved directory roots (path traversal defense).
        """
        if not file_path or not isinstance(file_path, str):
            raise DatasetLoaderError("File path must be a non-empty string.")

        abs_path = os.path.abspath(file_path)

        if not os.path.exists(abs_path):
            raise DatasetLoaderError(f"Dataset file not found: {file_path}")

        if not os.path.isfile(abs_path):
            raise DatasetLoaderError(f"Path is not a regular file: {file_path}")

        ext = os.path.splitext(abs_path)[1].lower()
        if ext not in self.ALLOWED_EXTENSIONS:
            raise DatasetLoaderError(f"Unsupported file format '{ext}'. Allowed: {list(self.ALLOWED_EXTENSIONS)}")

        # Verify path containment
        is_safe = any(abs_path.startswith(base_dir) for base_dir in self.allowed_base_dirs)
        # Also permit if inside current project root
        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../"))
        if abs_path.startswith(project_root):
            is_safe = True

        if not is_safe:
            raise DatasetLoaderError(f"Access denied: path '{file_path}' is outside approved directories.")

        # Check for empty file
        if os.path.getsize(abs_path) == 0:
            raise DatasetLoaderError(f"Dataset file is empty (0 bytes): {file_path}")

        return abs_path

    def load_dataset(self, file_path: str, nrows: Optional[int] = None) -> pd.DataFrame:
        """
        Loads the complete dataset into a pandas DataFrame.
        """
        safe_path = self.validate_file_path(file_path)

        try:
            df = pd.read_csv(safe_path, nrows=nrows)
        except pd.errors.EmptyDataError:
            raise DatasetLoaderError(f"Dataset file contains no parseable data: {file_path}")
        except pd.errors.ParserError as e:
            raise DatasetLoaderError(f"Malformed CSV file syntax: {e}")
        except Exception as e:
            raise DatasetLoaderError(f"Failed to read dataset: {str(e)}")

        if df.empty:
            raise DatasetLoaderError(f"Dataset contains 0 records: {file_path}")

        return df

    def stream_chunks(
        self, file_path: str, chunk_size: int = DEFAULT_CHUNK_SIZE
    ) -> Generator[pd.DataFrame, None, None]:
        """
        Generator yielding DataFrame chunks for high-volume dataset streams.
        """
        safe_path = self.validate_file_path(file_path)
        try:
            for chunk in pd.read_csv(safe_path, chunksize=chunk_size):
                if not chunk.empty:
                    yield chunk
        except Exception as e:
            raise DatasetLoaderError(f"Streaming error on dataset: {str(e)}")
