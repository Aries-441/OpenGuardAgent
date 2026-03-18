import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from openguard.rag.splitter import split_java_file


class RAGSplitterTests(unittest.TestCase):
    def test_split_java_file_extracts_chunk_metadata(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            file_path = Path(tmp_dir) / "OrderController.java"
            file_path.write_text(
                "\n".join(
                    [
                        "package demo;",
                        "import org.springframework.security.core.context.SecurityContext;",
                        "class OrderController {",
                        "  @PreAuthorize(\"hasRole('ADMIN')\")",
                        "  public void updateOrder(String id){",
                        "    if (SecurityContextHolder.getContext() == null) throw new AccessDeniedException();",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            chunks = split_java_file(file_path)
        self.assertTrue(chunks)
        self.assertTrue(any(c.chunk_type.value == "file" for c in chunks))
        method_chunks = [c for c in chunks if c.chunk_type.value == "method"]
        self.assertTrue(method_chunks)
        method = method_chunks[0]
        self.assertGreaterEqual(method.line_start, 1)
        self.assertGreaterEqual(method.line_end, method.line_start)
        self.assertTrue(method.name)
        self.assertTrue(method.signature)
        self.assertTrue(method.security_indicators)


if __name__ == "__main__":
    unittest.main()
