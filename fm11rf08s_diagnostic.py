#!/usr/bin/env python3
"""
FM11RF08S Test Script - Diagnose and test write capabilities

This script specifically tests FM11RF08S cards to determine their capabilities
and provide guidance on whether they can be used for Saflok cloning.
"""

import sys
import os
import subprocess

def run_pm3_command(command):
    """Run a proxmark3 command and return the output."""
    try:
        result = subprocess.run(
            [os.path.expanduser("~/proxmark3/pm3"), "-c", command],
            capture_output=True,
            text=True,
            timeout=15
        )
        return result.stdout + result.stderr
    except Exception as e:
        return f"Error: {e}"

def test_card_info():
    """Get detailed card information."""
    print("=" * 50)
    print("CARD INFORMATION TEST")
    print("=" * 50)
    
    print("Reading basic card info...")
    info_output = run_pm3_command("hf 14a info")
    print(info_output)
    
    print("\nReading MIFARE info...")
    mf_output = run_pm3_command("hf mf info")
    print(mf_output)
    
    return "FM11RF08S" in mf_output

def test_read_capabilities():
    """Test if we can read from the card."""
    print("=" * 50)
    print("READ CAPABILITIES TEST")
    print("=" * 50)
    
    # Try reading with different keys
    keys_to_try = [
        "FFFFFFFFFFFF",  # Default key
        "000000000000",  # All zeros
        "A0A1A2A3A4A5",  # Common transport key
        "B0B1B2B3B4B5",  # Another common key
    ]
    
    for key in keys_to_try:
        print(f"\nTrying to read block 1 with key: {key}")
        output = run_pm3_command(f"hf mf rdbl --blk 1 -a -k {key}")
        if "error" not in output.lower() and "fail" not in output.lower():
            print(f"✓ SUCCESS with key {key}")
            print(output)
            return key
        else:
            print(f"✗ Failed with key {key}")
    
    return None

def test_write_capabilities(working_key):
    """Test if we can write to the card."""
    print("=" * 50)
    print("WRITE CAPABILITIES TEST")
    print("=" * 50)
    
    if not working_key:
        print("No working read key found, cannot test writes.")
        return False
    
    # Test data (harmless)
    test_data = "DEADBEEFCAFEBABE0123456789ABCDEF"
    
    print(f"Testing standard write to block 1 with key {working_key}...")
    write_output = run_pm3_command(f"hf mf wrbl --blk 1 -a -k {working_key} -d {test_data}")
    print(write_output)
    
    if "success" in write_output.lower() or "ok" in write_output.lower():
        print("✓ Standard write successful!")
        return True
    
    print("Standard write failed, trying magic commands...")
    
    # Try magic commands
    magic_commands = [
        f"hf mf csetblk --blk 1 -d {test_data}",
        f"hf mf csetblk {test_data[:8]}",  # Different syntax
    ]
    
    for cmd in magic_commands:
        print(f"Trying: {cmd}")
        magic_output = run_pm3_command(cmd)
        print(magic_output)
        
        if "success" in magic_output.lower() or "ok" in magic_output.lower():
            print("✓ Magic write successful!")
            return True
    
    print("✗ All write methods failed")
    return False

def provide_recommendations(is_fm11rf08s, can_read, can_write):
    """Provide recommendations based on test results."""
    print("=" * 50)
    print("RECOMMENDATIONS")
    print("=" * 50)
    
    if is_fm11rf08s:
        print("✓ Card identified as FM11RF08S")
    else:
        print("⚠ Card type unclear or not FM11RF08S")
    
    if can_read:
        print("✓ Card can be read successfully")
    else:
        print("✗ Card cannot be read - positioning issue or incompatible card")
        print("RECOMMENDATION: Try repositioning or use a different card")
        return
    
    if can_write:
        print("✓ Card can be written to - SUITABLE FOR SAFLOK CLONING")
        print("RECOMMENDATION: This card should work with the enhanced cloning script")
    else:
        print("✗ Card has write protection - NOT SUITABLE FOR SAFLOK CLONING")
        print("RECOMMENDATION: Use a different card:")
        print("  • Standard MIFARE Classic 1K")
        print("  • Different FM11RF08S from another manufacturer")
        print("  • Known-good magic card (Gen1A/Gen1B)")

def main():
    """Main test function."""
    print("FM11RF08S Diagnostic Tool")
    print("This will test your card's compatibility with Saflok cloning")
    print()
    input("Place your FM11RF08S card on the Proxmark3 antenna and press Enter...")
    
    # Run tests
    is_fm11rf08s = test_card_info()
    working_key = test_read_capabilities()
    can_write = test_write_capabilities(working_key) if working_key else False
    
    # Provide recommendations
    provide_recommendations(is_fm11rf08s, working_key is not None, can_write)
    
    print("\n" + "=" * 50)
    print("DIAGNOSTIC COMPLETE")
    print("=" * 50)

if __name__ == "__main__":
    main()