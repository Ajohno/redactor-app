from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox
from pathlib import Path
from typing import List, Set

import pdfplumber
from presidio_analyzer import AnalyzerEngine, RecognizerResult
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

# OPTIONAL: Save output to PDF (comment out if you don't want PDF output)
try:
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import LETTER
    from reportlab.lib.units import inch
    REPORTLAB_AVAILABLE = True
except Exception:
    REPORTLAB_AVAILABLE = False


# ----------------------------
# 1) POLICY (same idea as your CLI script)
# ----------------------------

ENTITY_TYPES_TO_REDACT: Set[str] = {
    "PERSON",
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
    "LOCATION",
    "DATE_TIME",
}

OPERATORS = {
    "PERSON": OperatorConfig("replace", {"new_value": "[NAME REDACTED]"}),
    "PHONE_NUMBER": OperatorConfig("mask", {"masking_char": "*", "chars_to_mask": 8, "from_end": False}),
    "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "[EMAIL REDACTED]"}),
    "LOCATION": OperatorConfig("replace", {"new_value": "[LOCATION REDACTED]"}),
    "DATE_TIME": OperatorConfig("replace", {"new_value": "[DATE REDACTED]"}),
}


# ----------------------------
# 2) CORE FUNCTIONS (reuse your logic)
# ----------------------------

def extract_text_from_pdf(pdf_path: Path) -> str:
    """Extracts text from a text-based PDF. Scanned PDFs will likely return little/none."""
    chunks: List[str] = []
    with pdfplumber.open(str(pdf_path)) as pdf:
        for page in pdf.pages:
            chunks.append(page.extract_text() or "")
    return "\n".join(chunks).strip()


def detect_pii(analyzer: AnalyzerEngine, text: str) -> List[RecognizerResult]:
    """Run Presidio Analyzer to detect PII."""
    return analyzer.analyze(text=text, language="en")


def filter_results(results: List[RecognizerResult], allowed_types: Set[str]) -> List[RecognizerResult]:
    """Keep only entity types we want to redact (policy decision)."""
    return [r for r in results if r.entity_type in allowed_types]


def redact_text(anonymizer: AnonymizerEngine, text: str, results: List[RecognizerResult]) -> str:
    """Apply redaction operators to the text."""
    return anonymizer.anonymize(
        text=text,
        analyzer_results=results,
        operators=OPERATORS
    ).text


def wrap_lines(text: str, max_chars: int = 95) -> List[str]:
    """Basic word wrap by character count (good enough for demo PDF output)."""
    lines: List[str] = []
    for paragraph in text.splitlines():
        if not paragraph.strip():
            lines.append("")
            continue
        while len(paragraph) > max_chars:
            cut = paragraph.rfind(" ", 0, max_chars)
            if cut == -1:
                cut = max_chars
            lines.append(paragraph[:cut].rstrip())
            paragraph = paragraph[cut:].lstrip()
        lines.append(paragraph)
    return lines


def save_text_as_pdf(pdf_path: Path, text: str, title: str = "Redacted Output") -> None:
    """Save redacted text into a simple PDF (does not preserve original PDF layout)."""
    if not REPORTLAB_AVAILABLE:
        raise RuntimeError("ReportLab not installed. Run: py -m pip install reportlab")

    c = canvas.Canvas(str(pdf_path), pagesize=LETTER)
    width, height = LETTER

    left_margin = 1 * inch
    right_margin = 1 * inch
    top_margin = 1 * inch
    bottom_margin = 1 * inch

    y = height - top_margin

    c.setFont("Helvetica-Bold", 14)
    c.drawString(left_margin, y, title)
    y -= 0.4 * inch

    c.setFont("Helvetica", 11)
    line_height = 14

    for line in wrap_lines(text, max_chars=95):
        if y < bottom_margin:
            c.showPage()
            c.setFont("Helvetica", 11)
            y = height - top_margin
        c.drawString(left_margin, y, line)
        y -= line_height

    c.save()


# ----------------------------
# 3) TKINTER UI APP
# ----------------------------

class PresidioRedactorApp:
    """
    A minimal Tkinter UI wrapper around Presidio.

    UI layout:
      - Buttons at top: Load PDF, Load TXT, Redact, Save TXT, Save PDF
      - Two text boxes: Original (left), Redacted (right)
      - Status label at bottom

    We keep analyzer/anonymizer as single instances to avoid re-initializing them each click.
    """

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Presidio Redaction Demo (Text/PDF → Redacted Output)")

        # Presidio engines (created once)
        self.analyzer = AnalyzerEngine()
        self.anonymizer = AnonymizerEngine()

        # Data
        self.original_text: str = ""
        self.redacted_text: str = ""

        # ---------- Top control bar ----------
        top = tk.Frame(root)
        top.pack(fill="x", padx=10, pady=10)

        tk.Button(top, text="Load PDF", command=self.load_pdf).pack(side="left", padx=5)
        tk.Button(top, text="Load Text File", command=self.load_text_file).pack(side="left", padx=5)
        tk.Button(top, text="Redact", command=self.run_redaction).pack(side="left", padx=5)

        tk.Button(top, text="Save Redacted as TXT", command=self.save_redacted_txt).pack(side="left", padx=20)

        # Only show PDF save if reportlab is installed
        if REPORTLAB_AVAILABLE:
            tk.Button(top, text="Save Redacted as PDF", command=self.save_redacted_pdf).pack(side="left", padx=5)
        else:
            tk.Button(
                top,
                text="Save PDF (install reportlab)",
                command=self.explain_reportlab
            ).pack(side="left", padx=5)

        # ---------- Text areas ----------
        middle = tk.Frame(root)
        middle.pack(fill="both", expand=True, padx=10, pady=10)

        # Left: Original
        left_frame = tk.Frame(middle)
        left_frame.pack(side="left", fill="both", expand=True, padx=(0, 5))

        tk.Label(left_frame, text="Original / Input").pack(anchor="w")
        self.original_box = tk.Text(left_frame, wrap="word")
        self.original_box.pack(fill="both", expand=True)

        # Right: Redacted
        right_frame = tk.Frame(middle)
        right_frame.pack(side="left", fill="both", expand=True, padx=(5, 0))

        tk.Label(right_frame, text="Redacted Output").pack(anchor="w")
        self.redacted_box = tk.Text(right_frame, wrap="word")
        self.redacted_box.pack(fill="both", expand=True)

        # ---------- Status bar ----------
        self.status = tk.StringVar(value="Ready. Load a PDF or type/paste text into the left box.")
        tk.Label(root, textvariable=self.status, anchor="w").pack(fill="x", padx=10, pady=(0, 10))

        # Optional: preload some placeholder text for easier demo
        demo_text = (
            "John Brown lives at 10 Hope Road, Kingston.\n"
            "Phone: 876-555-1234\n"
            "Email: john.brown@email.com\n"
            "Date: January 30, 2026\n"
        )
        self.original_box.insert("1.0", demo_text)

    # ---------- Button handlers ----------

    def load_pdf(self) -> None:
        """Open a file picker, extract PDF text, and put it in the original box."""
        path = filedialog.askopenfilename(
            title="Select PDF",
            filetypes=[("PDF files", "*.pdf")]
        )
        if not path:
            return

        try:
            text = extract_text_from_pdf(Path(path))
            if not text:
                messagebox.showwarning(
                    "No Text Found",
                    "This PDF has no extractable text (might be scanned). Use a text-based PDF for the demo."
                )
                return

            self.original_text = text
            self.original_box.delete("1.0", "end")
            self.original_box.insert("1.0", text)

            self.status.set(f"Loaded PDF: {Path(path).name}")
        except Exception as e:
            messagebox.showerror("Error loading PDF", str(e))

    def load_text_file(self) -> None:
        """Open a file picker to load a text file into the original box."""
        path = filedialog.askopenfilename(
            title="Select Text File",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        if not path:
            return

        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            self.original_text = text
            self.original_box.delete("1.0", "end")
            self.original_box.insert("1.0", text)
            self.status.set(f"Loaded text file: {Path(path).name}")
        except Exception as e:
            messagebox.showerror("Error loading file", str(e))

    def run_redaction(self) -> None:
        """
        Pull the latest text from the left box,
        detect entities, filter by policy, and redact into the right box.
        """
        text = self.original_box.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo("No input", "Please load a PDF/text file or type text into the left box.")
            return

        try:
            detected = detect_pii(self.analyzer, text)
            to_redact = filter_results(detected, ENTITY_TYPES_TO_REDACT)
            redacted = redact_text(self.anonymizer, text, to_redact)

            self.original_text = text
            self.redacted_text = redacted

            self.redacted_box.delete("1.0", "end")
            self.redacted_box.insert("1.0", redacted)

            self.status.set(f"Redacted: {len(to_redact)} item(s) detected and processed.")
        except Exception as e:
            messagebox.showerror("Redaction error", str(e))

    def save_redacted_txt(self) -> None:
        """Save the redacted output as a .txt file."""
        if not self.redacted_text.strip():
            messagebox.showinfo("Nothing to save", "Run redaction first.")
            return

        path = filedialog.asksaveasfilename(
            title="Save redacted TXT",
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt")]
        )
        if not path:
            return

        try:
            Path(path).write_text(self.redacted_text, encoding="utf-8")
            self.status.set(f"Saved TXT: {Path(path).name}")
        except Exception as e:
            messagebox.showerror("Save error", str(e))

    def save_redacted_pdf(self) -> None:
        """Save the redacted output as a simple PDF (requires reportlab)."""
        if not self.redacted_text.strip():
            messagebox.showinfo("Nothing to save", "Run redaction first.")
            return

        if not REPORTLAB_AVAILABLE:
            messagebox.showerror("PDF export unavailable", "Install reportlab: py -m pip install reportlab")
            return

        path = filedialog.asksaveasfilename(
            title="Save redacted PDF",
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf")]
        )
        if not path:
            return

        try:
            save_text_as_pdf(Path(path), self.redacted_text, title="Redacted Output")
            self.status.set(f"Saved PDF: {Path(path).name}")
        except Exception as e:
            messagebox.showerror("Save PDF error", str(e))

    def explain_reportlab(self) -> None:
        """Explain why the PDF button is disabled and how to enable it."""
        messagebox.showinfo(
            "PDF export",
            "To enable saving output as PDF, install ReportLab:\n\n"
            "py -m pip install reportlab\n\n"
            "Then re-run the app."
        )


def main() -> None:
    root = tk.Tk()
    root.geometry("1100x650")  # nice demo window size
    app = PresidioRedactorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
