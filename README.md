# Online Pharmacy Management System (OPMS)

**Prepared by:** Tanay Bose (Roll No.: 13000124107)  
**Department:** Computer Science and Engineering — CSE (B), Techno Main Salt Lake, Kolkata – 700091  
**Course:** Software Engineering (ESC-501) | Version 1.0

---

## Running the Website

### Option 1: Full-Stack Mode (Node.js + Express + SQLite)
1. Ensure [Node.js LTS](https://nodejs.org/) is installed.
2. In this folder, run:
   ```bash
   npm install
   npm start
   ```
3. Open `http://localhost:3000` in your browser.

### Option 2: Instant Standalone Browser Mode (No Backend Required)
If Node.js is not installed yet, simply open `public/index.html` directly in Google Chrome, Microsoft Edge, or Firefox. The front-end automatically switches to **Standalone Browser Mode** using `localStorage` with the same seeded medicines, RBAC roles, FEFO batch deduction, prescription upload/verification, and order tracking.

---

## Demo Accounts (Password: `Demo@123`)

| Role | Email | Capabilities |
| :--- | :--- | :--- |
| **Customer** | `customer@opms.in` | Search medicines, add to cart, upload Rx, place orders, track & print invoices |
| **Pharmacist** | `pharmacist@opms.in` | Review uploaded prescriptions, Approve/Reject Schedule H/H1 Rx orders |
| **Admin** | `admin@opms.in` | Add/remove medicines & batches, view low-stock & near-expiry alerts, sales stats |
| **Delivery Partner** | `delivery@opms.in` | Update fulfillment status (`Packed` → `Out for Delivery` → `Delivered`) |

---

## SRS Functional Requirements Implemented
1. **User Registration & Login (FR 1–2):** Validation, duplicate email/phone checks, bcrypt password hashing (backend), and RBAC dashboards.
2. **Medicine Search (FR 3):** Search by brand name, generic salt composition, category, or code; clear **OTC** vs **Rx Required (Schedule H/H1)** badges.
3. **Medicine & Inventory Management (FR 4, FR 10):** Admin add/remove medicines with validation (no negative price or past expiry), **FEFO (First-Expired, First-Out)** batch allocation, low-stock (≤ 15) & 90-day expiry alerts.
4. **Prescription Management (FR 5):** JPG/PNG/PDF upload (≤ 5 MB), pharmacist preview & Approve/Reject workflow, automatic stock restoration on rejection.
5. **Cart & Order Management (FR 6–7):** Stock-checked cart, 5% GST calculation to 2 decimal places, atomic SQLite transaction (`BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`) for order placement.
6. **Payment Processing & Tracking (FR 8–9):** Online Payment (with simulated failure/retry toggle) and Cash on Delivery (COD), printable digital invoice, and 5-step tracking (`Placed` → `Verified` → `Packed` → `Out for Delivery` → `Delivered`).
