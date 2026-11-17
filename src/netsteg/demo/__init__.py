"""End-to-end demonstration: build a realistic capture, triage it, score the result.

``netsteg demo`` prepares everything a live demo needs on one laptop, with no
download and no lab: it trains Layer 3, sets each layer's threshold from clean
images, writes a capture of HTTP, SMTP, FTP and SMB traffic carrying clean and
hidden-data PNGs, runs ``netsteg triage`` on it and prints how each image was
ranked against the ground truth.

The images come from photos the model and the thresholds never saw. Results are
a demonstration, not the project's evaluation (which runs on BOSSbase and RAISE).
"""
