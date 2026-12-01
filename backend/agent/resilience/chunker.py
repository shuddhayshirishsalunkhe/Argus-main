import re
from typing import List, Dict, Any, Tuple
from backend.agent.state import CodeChunk, DiffHunk


class DiffParserAndChunker:
    """
    Intelligently parses unified git diffs and partitions large codebases
    into token-budgeted chunks for robust agent analysis.
    """

    def __init__(self, max_lines_per_chunk: int = 150):
        self.max_lines_per_chunk = max_lines_per_chunk

    def parse_diff_files(self, diff_text: str) -> List[Dict[str, Any]]:
        """
        Splits unified diff into individual file diff blocks.
        """
        files = []
        # Match diff --git a/... b/... or +++ b/...
        file_splits = re.split(r'(?=diff --git a/|(?:\n|^)--- a/|\n\+\+\+ b/)', diff_text)
        
        current_file_path = "unknown"
        current_content = []
        
        lines = diff_text.splitlines()
        i = 0
        current_file = None
        
        while i < len(lines):
            line = lines[i]
            if line.startswith("diff --git "):
                if current_file:
                    files.append(current_file)
                # extract file name
                parts = line.split()
                file_name = parts[-1].lstrip("b/") if len(parts) >= 4 else "unknown"
                current_file = {
                    "file_path": file_name,
                    "lines": [line],
                    "additions": 0,
                    "deletions": 0
                }
            elif line.startswith("+++ b/"):
                file_name = line.replace("+++ b/", "").strip()
                if not current_file:
                    current_file = {
                        "file_path": file_name,
                        "lines": [line],
                        "additions": 0,
                        "deletions": 0
                    }
                else:
                    current_file["file_path"] = file_name
                    current_file["lines"].append(line)
            else:
                if current_file is None:
                    # diff without diff --git header
                    current_file = {
                        "file_path": "code_changes.diff",
                        "lines": [],
                        "additions": 0,
                        "deletions": 0
                    }
                current_file["lines"].append(line)
                if line.startswith("+") and not line.startswith("+++"):
                    current_file["additions"] += 1
                elif line.startswith("-") and not line.startswith("---"):
                    current_file["deletions"] += 1
            i += 1
            
        if current_file and current_file["lines"]:
            files.append(current_file)
            
        return files

    def partition_into_chunks(self, diff_text: str) -> List[CodeChunk]:
        """
        Intelligently partitions the diff into budgeted chunks.
        If diff is small, returns a single unified chunk.
        If diff is large or touches many files, partitions by file and hunk boundary.
        """
        if not diff_text or not diff_text.strip():
            return [
                CodeChunk(
                    chunk_id=1,
                    total_chunks=1,
                    file_path="empty",
                    start_line=1,
                    end_line=1,
                    content="",
                    line_count=0
                )
            ]

        parsed_files = self.parse_diff_files(diff_text)
        chunks: List[CodeChunk] = []
        
        # If total lines across all files is small, keep as single chunk
        total_lines = len(diff_text.splitlines())
        if total_lines <= self.max_lines_per_chunk and len(parsed_files) <= 3:
            primary_file = parsed_files[0]["file_path"] if parsed_files else "diff"
            return [
                CodeChunk(
                    chunk_id=1,
                    total_chunks=1,
                    file_path=primary_file,
                    start_line=1,
                    end_line=total_lines,
                    content=diff_text,
                    line_count=total_lines
                )
            ]

        # Multi-file or massive diff: partition by file and hunk
        for file_info in parsed_files:
            file_path = file_info["file_path"]
            file_lines = file_info["lines"]
            
            if len(file_lines) <= self.max_lines_per_chunk:
                chunks.append(
                    CodeChunk(
                        chunk_id=len(chunks) + 1,
                        total_chunks=0,  # will update after loop
                        file_path=file_path,
                        start_line=1,
                        end_line=len(file_lines),
                        content="\n".join(file_lines),
                        line_count=len(file_lines)
                    )
                )
            else:
                # File itself exceeds budget: split into hunk slices
                current_hunk_lines = []
                hunk_start = 1
                
                for idx, line in enumerate(file_lines, 1):
                    current_hunk_lines.append(line)
                    if len(current_hunk_lines) >= self.max_lines_per_chunk or (
                        len(current_hunk_lines) >= 80 and line.startswith("@@")
                    ):
                        chunks.append(
                            CodeChunk(
                                chunk_id=len(chunks) + 1,
                                total_chunks=0,
                                file_path=file_path,
                                start_line=hunk_start,
                                end_line=idx,
                                content="\n".join(current_hunk_lines),
                                line_count=len(current_hunk_lines)
                            )
                        )
                        current_hunk_lines = []
                        hunk_start = idx + 1
                        
                if current_hunk_lines:
                    chunks.append(
                        CodeChunk(
                            chunk_id=len(chunks) + 1,
                            total_chunks=0,
                            file_path=file_path,
                            start_line=hunk_start,
                            end_line=len(file_lines),
                            content="\n".join(current_hunk_lines),
                            line_count=len(current_hunk_lines)
                        )
                    )

        # Update total_chunks metadata for every chunk
        total_count = len(chunks)
        for chunk in chunks:
            chunk.total_chunks = total_count
            
        return chunks
