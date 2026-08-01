# Network Port Scanner & Service Enumerator

A lightweight Python-based network diagnostic and audit tool designed to inspect local IP addresses, enumerate open TCP ports, and capture service identification banners.

---

## 🚀 Features Implemented

* **Day 1:** Implemented a single-threaded TCP socket connection engine with port-to-service mapping and basic banner grabbing capabilities.
* **Day 2:** Upgraded performance using `concurrent.futures.ThreadPoolExecutor` for multi-threaded, high-speed concurrent port scanning.
* **Day 3:** Added structured reporting features to export scan metadata and results into **JSON** (`--output-json`) and **CSV** (`--output-csv`) files.
