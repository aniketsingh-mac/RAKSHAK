# RAKSHAK — Documentation

## Project Synopsis
RAKSHAK is a beginner-friendly cyber security awareness and protection toolkit combining simple analysis modules with a glassmorphism UI and Flask backend.

## Abstract
This project demonstrates basic security scanning heuristics and reporting, designed for educational and academic use only.

## Problem Statement
Many beginners lack a consolidated toolkit to learn about password strength, phishing detection, malware indicators and basic network scanning.

## Objectives
- Provide interactive modules for common security checks.
- Store session results and generate a consolidated PDF report.

## Scope
Educational use; not for production-grade scanning.

## Existing vs Proposed
Existing: scattered tools and tutorials.
Proposed: single neat UI bundling beginner modules.

## Technologies
- Python, Flask, Jinja2
- HTML/CSS (Glassmorphism)
- reportlab for PDF generation

## Feasibility
All components are lightweight and runnable locally.

## System Architecture
Single Flask app with modular functions and Jinja templates.

## Diagrams (ASCII)
UML (very simple):
[User] --> [Flask App] --> [Templates / Static]
   |
  [Report PDF]

## SRS / Testing / Future enhancements
See TESTING.md and FUTURE.md included.

