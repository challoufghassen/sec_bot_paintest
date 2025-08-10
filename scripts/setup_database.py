#!/usr/bin/env python3
"""
Database setup script for Security Scanner
Creates the necessary tables and initial data
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app
from modules.database import db

def setup_database():
    """Create all database tables"""
    with app.app_context():
        # Create all tables
        db.create_all()
        print("✅ Database tables created successfully!")
        
        # Print table information
        print("\n📊 Created tables:")
        print("- scan_result: Stores scan metadata and results")
        print("- vulnerability: Stores individual vulnerability findings")
        
        print("\n🚀 Database setup complete! You can now run the application.")

if __name__ == "__main__":
    setup_database()
