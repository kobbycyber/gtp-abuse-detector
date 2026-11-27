# Paper

`manuscript.docx` and `manuscript.pdf` are generated from the result files in
`../results/`; every number in the text and tables is read from those files.

```bash
python3 paper/build_figures.py      # figures/*.pdf and *.png
python3 paper/build_paper.py        # manuscript.docx
cd paper && soffice --headless --convert-to pdf manuscript.docx
```

The builders need `python-docx`, `reportlab` and `pypdfium2`; the PDF needs
LibreOffice Writer (the figures and the PDF in this folder were produced with
python-docx 1.2.0, ReportLab 4.4.9, pypdfium2 5.13.0 and LibreOffice 24.2 on
Ubuntu 24.04). `build_paper.py` stops with an error if a reference is uncited,
a table or figure is referenced out of order, or a cross-check against the
result files fails.

`highlights.txt` holds the submission highlights and `cover_letter.md` a draft
cover letter.
