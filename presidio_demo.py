"""
presidio_demo.py
================

A simple, demo-friendly Presidio project that:
  1) Accepts either plain text OR a PDF file
  2) Detects sensitive entities (PII) using Presidio Analyzer
  3) Redacts (anonymizes) those entities using Presidio Anonymizer
  4) Prints results and saves output to a file

Why this is good for a workplace demo:
  - The "policy" (what to redact) is explicit and easy to change
  - The redaction style is controlled (mask vs replace)
  - You can run it locally (data doesn't have to leave the machine)

Commands:

Redact a text string
python presidio_demo.py --text "This is the text"

Redact a text file
python presidio_demo.py --text-file sample.txt

Redact a PDF 
python presidio_demo.py --pdf sample.pdf


"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Set

import pdfplumber
from presidio_analyzer import AnalyzerEngine, RecognizerResult
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig


# ----------------------------
# 1) CONFIG: Your redaction "policy"
# ----------------------------

@dataclass(frozen=True)
class RedactionPolicy:
    """
    Defines what we redact and how.

    entity_types:
      - A set of Presidio entity labels we want to redact.
        Examples: "PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS", "LOCATION"

    operators:
      - A mapping from entity label -> OperatorConfig
      - OperatorConfig controls HOW redaction happens:
          * "replace" -> replaces the detected text with a placeholder
          * "mask"    -> masks characters (e.g., ********1234)
    """
    entity_types: Set[str]
    operators: dict


DEFAULT_POLICY = RedactionPolicy(
    entity_types={
        # Common workplace-sensitive identifiers:
        "PERSON",
        "PHONE_NUMBER",
        "EMAIL_ADDRESS",
        "LOCATION",         # you may choose to remove this in some contexts
        "DATE_TIME",        # optional: sometimes dates identify people
        # Add more as needed, e.g. "CREDIT_CARD", "IP_ADDRESS"
    },
    operators={
        # Replace names entirely (keeps document readable, preserves structure)
        "PERSON": OperatorConfig("replace", {"new_value": "[NAME REDACTED]"}),

        # Mask phone numbers so you keep format-ish but hide most digits
        # chars_to_mask=8: masks 8 chars from the start; keep last digits visible
        "PHONE_NUMBER": OperatorConfig(
            "mask",
            {"masking_char": "*", "chars_to_mask": 8, "from_end": False}
        ),

        # Replace emails entirely
        "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "[EMAIL REDACTED]"}),

        # Replace locations (choose based on your needs)
        "LOCATION": OperatorConfig("replace", {"new_value": "[LOCATION REDACTED]"}),

        # Replace date/time (optional)
        "DATE_TIME": OperatorConfig("replace", {"new_value": "[DATE REDACTED]"}),
    },
)


# ----------------------------
# 2) INPUT HELPERS
# ----------------------------

def read_text_input(text: Optional[str], text_file: Optional[Path]) -> str:
    """
    Read text either from:
      - --text "some string"
      - --text-file path/to/file.txt

    Returns:
      A string with the input text.

    Raises:
      ValueError if no input provided.
    """
    if text:
        return text

    if text_file:
        return text_file.read_text(encoding="utf-8", errors="replace")

    raise ValueError("No text input provided. Use --text or --text-file.")


def extract_text_from_pdf(pdf_path: Path) -> str:
    """
    Extract text from a PDF using pdfplumber.

    Note:
      This extracts *text layer* content. If the PDF is a scanned image,
      you will likely need OCR (optical character recognition) for good results.
      For a demo, use a PDF that has selectable text.
    """
    chunks: List[str] = []
    with pdfplumber.open(str(pdf_path)) as pdf:
        for page in pdf.pages:
            page_text = page.extract_text() or ""
            chunks.append(page_text)

    return "\n".join(chunks).strip()


# ----------------------------
# 3) PRESIDIO CORE: detect + redact
# ----------------------------

def detect_pii(analyzer: AnalyzerEngine, text: str, language: str = "en") -> List[RecognizerResult]:
    """
    Run Presidio Analyzer to detect potential PII.

    Returns:
      A list of RecognizerResult objects:
        - entity_type: label like "PERSON", "PHONE_NUMBER"
        - start/end: character offsets in the input text
        - score: confidence score (0..1-ish)
    """
    return analyzer.analyze(text=text, language=language)


def filter_results(results: Iterable[RecognizerResult], allowed_entity_types: Set[str]) -> List[RecognizerResult]:
    """
    Keep only entities we WANT to redact (policy decision).

    This is where you control "what the program will redact vs won't".
    """
    return [r for r in results if r.entity_type in allowed_entity_types]


def redact_text(
    anonymizer: AnonymizerEngine,
    text: str,
    results_to_redact: List[RecognizerResult],
    operators: dict,
) -> str:
    """
    Apply anonymization (redaction) to the text.

    The 'operators' dictionary defines redaction style per entity type.
    """
    redacted = anonymizer.anonymize(
        text=text,
        analyzer_results=results_to_redact,
        operators=operators,
    )
    return redacted.text


def print_detection_summary(text: str, results: List[RecognizerResult]) -> None:
    """
    Prints a readable summary of what was detected.
    Useful in demos: you show "here's what it found" before redacting.
    """
    print("\n--- DETECTION SUMMARY ---")
    if not results:
        print("No entities detected.")
        return

    # Sort results by where they appear in the text
    results = sorted(results, key=lambda r: r.start)

    for r in results:
        snippet = text[r.start:r.end]
        print(f"- {r.entity_type:<14} | score={r.score:.2f} | '{snippet}'")


# ----------------------------
# 4) CLI: run as a script
# ----------------------------

def main() -> None:
    """
    Example usage:

      # Redact direct text
      python presidio_demo.py --text "John Brown email is john@example.com"

      # Redact a text file
      python presidio_demo.py --text-file sample.txt

      # Redact a PDF (must have selectable text)
      python presidio_demo.py --pdf sample.pdf

    Output:
      - Prints detected entities
      - Prints redacted text
      - Saves redacted output to redacted_output.txt
    """
    parser = argparse.ArgumentParser(description="Simple Presidio redaction demo")
    parser.add_argument("--text", type=str, help="Input text string")
    parser.add_argument("--text-file", type=Path, help="Path to a .txt file")
    parser.add_argument("--pdf", type=Path, help="Path to a PDF file (text-based)")
    parser.add_argument("--out", type=Path, default=Path("redacted_output.txt"), help="Output file path")

    args = parser.parse_args()

    # 1) Load input text
    if args.pdf:
        input_text = extract_text_from_pdf(args.pdf)
        if not input_text:
            raise ValueError("No extractable text found in PDF. Use a text-based PDF for this demo.")
    else:
        input_text = read_text_input(args.text, args.text_file)

    # 2) Initialize Presidio engines (main objects you use)
    analyzer = AnalyzerEngine()
    anonymizer = AnonymizerEngine()

    # 3) Detect entities
    detected = detect_pii(analyzer, input_text, language="en")

    # 4) Filter based on policy (what we actually redact)
    to_redact = filter_results(detected, DEFAULT_POLICY.entity_types)

    # Optional: print summary for demo storytelling
    print_detection_summary(input_text, to_redact)

    # 5) Redact using policy operators (how we redact)
    redacted_text = redact_text(
        anonymizer=anonymizer,
        text=input_text,
        results_to_redact=to_redact,
        operators=DEFAULT_POLICY.operators
    )

    # 6) Output
    print("\n--- REDACTED OUTPUT ---")
    print(redacted_text)

    args.out.write_text(redacted_text, encoding="utf-8")
    print(f"\nSaved redacted output to: {args.out.resolve()}")


if __name__ == "__main__":
    main()
