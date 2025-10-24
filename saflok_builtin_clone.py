#!/usr/bin/env python3
"""
Proxmark3 Saflok Card Cloner using Built-in Commands

This script uses only Proxmark3's built-in Saflok commands:
- hf saflok read     : Read and decrypt card data
- hf saflok modify   : Modify card fields
- hf saflok provision: Write card to blank

No manual encryption/decryption - everything is handled by Proxmark3 firmware.

Requirements:
- Proxmark3 with Iceman/RRG firmware
- proxmark3 client (pm3)
- Source Saflok card
- Blank MIFARE Classic 1K card(s)

Usage:
    python3 saflok_builtin_clone.py [path_to_pm3_client]
"""

import subprocess
import sys
import os
import re
from typing import Dict, Optional, Tuple
from datetime import datetime, timedelta


class Proxmark3Saflok:
    """Controller for Proxmark3 Saflok operations using built-in commands."""
    
    def __init__(self, pm3_client=None):
        """Initialize Proxmark3 controller."""
        if pm3_client is None:
            pm3_client = os.path.expanduser("~/proxmark3/pm3")
        else:
            pm3_client = os.path.expanduser(pm3_client)
        
        self.pm3_client = pm3_client
        self.check_proxmark3()
    
    def check_proxmark3(self):
        """Check if Proxmark3 client is available."""
        try:
            result = subprocess.run(
                [self.pm3_client, "--help"],
                capture_output=True,
                timeout=5
            )
            print(f"✓ Proxmark3 client found: {self.pm3_client}")
        except FileNotFoundError:
            print(f"ERROR: Proxmark3 client '{self.pm3_client}' not found!")
            print("Please install proxmark3 or provide the correct path.")
            sys.exit(1)
        except subprocess.TimeoutExpired:
            print(f"Warning: Proxmark3 client timed out on help command")
    
    def run_command(self, command: str, timeout=30) -> str:
        """Run a Proxmark3 command and return the output."""
        try:
            result = subprocess.run(
                [self.pm3_client, "-c", command],
                capture_output=True,
                text=True,
                timeout=timeout
            )
            return result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            print(f"ERROR: Command timed out: {command}")
            return ""
        except Exception as e:
            print(f"ERROR running command: {e}")
            return ""
    
    def read_card(self) -> Optional[Dict]:
        """
        Read Saflok card using built-in command.
        
        Returns:
            Dictionary with card data or None if failed
        """
        print("\n📖 Reading Saflok card...")
        output = self.run_command("hf saflok read")
        
        # Check if valid card found
        if "Valid Saflok card found!" not in output:
            print("✗ No valid Saflok card found")
            return None
        
        # Parse the output
        card_data = {}
        
        # Extract encrypted data (17 bytes)
        # Format: "Encrypted Data: 99C099560669136560E3D754B6AD3DD452"
        encrypted_match = re.search(r'Encrypted Data:\s*([0-9A-Fa-f]{34})', output)
        if encrypted_match:
            card_data['encrypted'] = encrypted_match.group(1)
        
        # Extract Card Level
        level_match = re.search(r'Card Level:\s*(\d+)', output)
        if level_match:
            card_data['level'] = int(level_match.group(1))
        
        # Extract Card Type
        type_match = re.search(r'Card Type:\s*(\d+)', output)
        if type_match:
            card_data['type'] = int(type_match.group(1))
        
        # Extract Card ID
        id_match = re.search(r'Card ID:\s*(\d+)', output)
        if id_match:
            card_data['id'] = int(id_match.group(1))
        
        # Extract Opening Key/Bits
        open_match = re.search(r'Opening (?:Bits|Key):\s*(\d+)', output)
        if open_match:
            card_data['open'] = int(open_match.group(1))
        
        # Extract Lock ID
        lock_match = re.search(r'Lock ID:\s*(\d+)', output)
        if lock_match:
            card_data['lock_id'] = int(lock_match.group(1))
        
        # Extract Pass Number
        pass_match = re.search(r'Pass Number:\s*(\d+)', output)
        if pass_match:
            card_data['pass_num'] = int(pass_match.group(1))
        
        # Extract Sequence and Combination
        seq_match = re.search(r'Sequence and Combination:\s*(\d+)', output)
        if seq_match:
            card_data['seq_combo'] = int(seq_match.group(1))
        
        # Extract Deadbolt Override
        deadbolt_match = re.search(r'Deadbolt Override:\s*(\d+)', output)
        if deadbolt_match:
            card_data['deadbolt'] = int(deadbolt_match.group(1))
        
        # Extract Restricted Days
        days_match = re.search(r'Restricted Days:\s*(\d+)', output)
        if days_match:
            card_data['days'] = int(days_match.group(1))
        
        # Extract Expire Date
        expire_match = re.search(r'Expire Date:\s*([\d\-:\s]+)', output)
        if expire_match:
            # Convert "2025-11-23 12:00" to "2025-11-23T12:00"
            date_str = expire_match.group(1).strip().replace(' ', 'T')
            card_data['expire'] = date_str
        
        # Extract Card Creation Date
        created_match = re.search(r'Card Creation Date:\s*([\d\-:\s]+)', output)
        if created_match:
            # Convert "2025-10-07 06:22" to "2025-10-07T06:22"
            date_str = created_match.group(1).strip().replace(' ', 'T')
            card_data['created'] = date_str
        
        # Extract Property ID
        prop_match = re.search(r'Property ID:\s*(\d+)', output)
        if prop_match:
            card_data['prop_id'] = int(prop_match.group(1))
        
        # Extract Checksum status
        checksum_match = re.search(r'Checksum:\s*0x([0-9A-Fa-f]{2})\s*\((ok|bad)\)', output)
        if checksum_match:
            card_data['checksum'] = checksum_match.group(1)
            card_data['checksum_ok'] = (checksum_match.group(2) == 'ok')
        
        if not card_data.get('encrypted'):
            print("✗ Failed to parse encrypted data")
            return None
        
        print("✓ Card read successfully!")
        return card_data
    
    def modify_card(self, encrypted_data: str, modifications: Dict) -> Optional[str]:
        """
        Modify card data using built-in command.
        
        Args:
            encrypted_data: Original encrypted data (17 bytes hex)
            modifications: Dictionary of fields to modify
            
        Returns:
            New encrypted data (17 bytes hex) or None if failed
        """
        print("\n✏️  Modifying card data...")
        
        # Build modify command - uses encrypted data
        command = f"hf saflok modify -d {encrypted_data}"
        
        # Add modification flags
        if 'level' in modifications:
            command += f" --level {modifications['level']}"
        if 'type' in modifications:
            command += f" --type {modifications['type']}"
        if 'id' in modifications:
            command += f" --id {modifications['id']}"
        if 'open' in modifications:
            command += f" --open {modifications['open']}"
        if 'lock_id' in modifications:
            command += f" --lock_id {modifications['lock_id']}"
        if 'pass_num' in modifications:
            command += f" --pass_num {modifications['pass_num']}"
        if 'seq_combo' in modifications:
            command += f" --seq_combo {modifications['seq_combo']}"
        if 'deadbolt' in modifications:
            command += f" --deadbolt {modifications['deadbolt']}"
        if 'days' in modifications:
            command += f" --days {modifications['days']}"
        if 'expire' in modifications:
            command += f" --expire {modifications['expire']}"
        if 'created' in modifications:
            command += f" --created {modifications['created']}"
        if 'prop_id' in modifications:
            command += f" --prop_id {modifications['prop_id']}"
        
        print(f"  Command: {command}")
        output = self.run_command(command)
        
        # Extract new encrypted data from output
        # Format: "Encrypted Data: XX XX XX XX ..."
        modified_match = re.search(r'Encrypted Data:\s*([0-9A-Fa-f]{34})', output)
        if modified_match:
            new_encrypted = modified_match.group(1)
            print(f"✓ Modified encrypted data: {new_encrypted}")
            return new_encrypted
        
        print("✗ Failed to modify card data")
        print(f"Output: {output[-500:]}")
        return None
    
    def provision_card(self, encrypted_data: str) -> bool:
        """
        Write card using built-in provision command.
        
        Args:
            encrypted_data: Encrypted data to write (17 bytes hex)
            
        Returns:
            True if successful
        """
        print("\n✍️  Provisioning card...")
        print(f"  Data: {encrypted_data}")
        
        command = f"hf saflok provision -d {encrypted_data}"
        output = self.run_command(command)
        
        # Check for success
        if "provisioned successfully" in output.lower():
            print("✓ Card provisioned successfully!")
            return True
        elif "auth error" in output.lower() and "provisioned successfully" in output.lower():
            print("✓ Card provisioned successfully!")
            return True
        else:
            print("✗ Provision failed!")
            print(f"Output: {output[-500:]}")
            return False
    
    def verify_card(self) -> bool:
        """
        Verify card by reading and checking status.
        
        Returns:
            True if card is valid
        """
        print("\n🔍 Verifying card...")
        output = self.run_command("hf saflok read")
        
        if "Valid Saflok card found!" in output and "(ok)" in output:
            print("✓ Card verified successfully!")
            
            # Extract and display key info
            id_match = re.search(r'Card ID:\s*(\d+)', output)
            seq_match = re.search(r'Sequence and Combination:\s*(\d+)', output)
            checksum_match = re.search(r'Checksum:\s*0x([0-9A-Fa-f]{2})\s*\(ok\)', output)
            
            if id_match:
                print(f"  Card ID: {id_match.group(1)}")
            if seq_match:
                print(f"  Sequence: {seq_match.group(1)}")
            if checksum_match:
                print(f"  Checksum: 0x{checksum_match.group(1)} (ok)")
            
            return True
        else:
            print("✗ Card verification failed!")
            return False
    
    def wipe_card(self) -> bool:
        """Wipe card to factory default state."""
        print("\n🧹 Wiping card to factory default state...")
        print("⚠️  WARNING: This will erase ALL data on the card!")
        
        # Step 1: Run autopwn to get all keys
        print("\n📖 Step 1: Reading card keys...")
        output = self.run_command("hf mf autopwn", timeout=60)
        
        if "failed" in output.lower() or "error" in output.lower():
            print("✗ Failed to read card keys")
            return False
        
        print("✓ Keys extracted")
        
        # Step 2: Wipe the card
        print("\n🧹 Step 2: Wiping all sectors...")
        wipe_output = self.run_command("hf mf wipe", timeout=60)
        
        if "Done!" in wipe_output:
            print("✓ Card wiped successfully!")
            return True
        else:
            print("✗ Failed to wipe card")
            return False


def display_menu():
    """Display the main menu."""
    print("\n" + "=" * 80)
    print(" " * 20 + "SAFLOK CARD CLONER - BUILT-IN COMMANDS")
    print("=" * 80)
    print("\nSelect operation:")
    print("-" * 80)
    
    print("\n  BASIC CLONING:")
    print("    1. Exact Clone (no modifications)")
    print("    2. Modify Card ID")
    print("    3. Modify Sequence/Combination")
    print("    4. Extend Expiration Date")
    
    print("\n  ADVANCED MODIFICATIONS:")
    print("    5. Modify Card Level")
    print("    6. Modify Card Type")
    print("    7. Modify Opening Bits")
    print("    8. Modify Lock ID")
    print("    9. Modify Pass Number")
    print("   10. Modify Deadbolt Override")
    print("   11. Modify Restricted Days")
    print("   12. Modify Property ID")
    print("   13. Modify Creation Date")
    
    print("\n  SPECIAL SYSTEM KEYS:")
    print("   14. Resequence Key (reset lock sequence)")
    print("   15. Emergency Key (emergency override)")
    print("   16. Primary Programming Key (PPK)")
    print("   17. Secondary Programming Key (SPK)")
    
    print("\n  CLOCK & CONTROL KEYS:")
    print("   18. Clock Date Key")
    print("   19. Clock Time Key")
    print("   20. Clock Run Key")
    print("   21. Battery Disconnect Key")
    print("   22. Enable Latch Key")
    print("   23. Disable Latch Key")
    
    print("\n  DIAGNOSTIC KEYS:")
    print("   24. Interrogation Key")
    print("   25. LED Diagnostics Key")
    print("   26. EPROM Version Key")
    print("   27. Low Battery Status Key")
    
    print("\n  ADVANCED KEYS:")
    print("   28. Erase Lock Memory Key")
    print("   29. E2 Changes Key")
    print("   30. Deadbolt Switch Status Key")
    print("   31. Knob Switch Status Key")
    print("   32. Latch Switch Status Key")
    
    print("\n  MULTIPLE MODIFICATIONS:")
    print("   33. Custom Modification (multiple fields)")
    
    print("\n  CARD MANAGEMENT:")
    print("   34. Erase Card (reset to factory default)")
    
    print("\n    0. Exit")
    print("-" * 80)


def get_user_choice(prompt: str, max_val: int) -> int:
    """Get validated user input."""
    while True:
        try:
            choice = input(prompt).strip()
            if not choice:
                return -1
            choice_num = int(choice)
            if 0 <= choice_num <= max_val:
                return choice_num
            print(f"Please enter a number between 0 and {max_val}")
        except ValueError:
            print("Please enter a valid number")
        except KeyboardInterrupt:
            print("\n\nCancelled by user.")
            sys.exit(0)


def create_special_key(card_data: Dict, key_type: str) -> Optional[Dict]:
    """
    Create special system key modifications based on key type.
    
    Args:
        card_data: Original card data
        key_type: Type of special key to create
        
    Returns:
        Dictionary of modifications
    """
    modifications = {}
    
    if key_type == 'battery_disconnect':
        modifications['level'] = 15
        modifications['type'] = 4
        modifications['id'] = 0x1D
        modifications['lock_id'] = 0x7C71
        modifications['open'] = 1  # true
        modifications['pass_num'] = 0x10
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 1  # true
        modifications['days'] = 0x7F
    
    elif key_type == 'clock_date':
        modifications['level'] = 15
        modifications['type'] = 5
        modifications['id'] = 0x02
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'clock_run':
        modifications['level'] = 15
        modifications['type'] = 5
        modifications['id'] = 0x09
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'clock_time':
        modifications['level'] = 15
        modifications['type'] = 5
        modifications['id'] = 0x01
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'deadbolt_switch_status':
        modifications['level'] = 15
        modifications['type'] = 5
        modifications['id'] = 0x06
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'disable_latch':
        modifications['level'] = 15
        modifications['type'] = 4
        modifications['id'] = 0x04
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'e2_changes':
        modifications['level'] = 15
        modifications['type'] = 2
        modifications['id'] = 0
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'emergency':
        modifications['level'] = 12  # EMERGENCY
        modifications['type'] = 0
        modifications['id'] = 0x01
        modifications['lock_id'] = 0x0001
        modifications['pass_num'] = 0
        modifications['open'] = 1  # true
        modifications['seq_combo'] = 0x0DD1
        modifications['deadbolt'] = 1  # false
        modifications['days'] = 0
    
    elif key_type == 'enable_latch':
        modifications['level'] = 15
        modifications['type'] = 4
        modifications['id'] = 0x03
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'eprom_version':
        modifications['level'] = 15
        modifications['type'] = 5
        modifications['id'] = 0
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'erase_lock_memory':
        modifications['level'] = 15
        modifications['type'] = 3
        modifications['id'] = 0
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'interrogation':
        modifications['level'] = 15
        modifications['type'] = 7
        modifications['id'] = 0x48
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0100
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'knob_switch_status':
        modifications['level'] = 15
        modifications['type'] = 5
        modifications['id'] = 0x05
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'latch_switch_status':
        modifications['level'] = 15
        modifications['type'] = 5
        modifications['id'] = 0x03
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'led_diagnostics':
        modifications['level'] = 15
        modifications['type'] = 1
        modifications['id'] = 0
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'low_battery_status':
        modifications['level'] = 15
        modifications['type'] = 5
        modifications['id'] = 0x08
        modifications['lock_id'] = 0x0000
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'primary_program':
        modifications['level'] = 15  # PRIMARY PROGRAMMING KEY
        modifications['type'] = 0
        modifications['id'] = 0x1D
        modifications['lock_id'] = 0x7C71
        modifications['open'] = 1  # true
        modifications['pass_num'] = 0x10
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 1  # true
        modifications['days'] = 0x7F
    
    elif key_type == 'resequence':
        modifications['level'] = 0
        modifications['type'] = 1
        modifications['id'] = 0x01
        modifications['pass_num'] = 0
        modifications['open'] = 0  # false
        modifications['deadbolt'] = 0  # false
        modifications['days'] = 0
    
    elif key_type == 'secondary_program':
        modifications['level'] = 14  # SECONDARY PROGRAMMING KEY
        modifications['type'] = 0
        modifications['id'] = 0x04
        modifications['lock_id'] = 0x0AA4
        modifications['open'] = 0  # false
        modifications['pass_num'] = 0x001C
        modifications['seq_combo'] = 0x0000
        modifications['deadbolt'] = 1  # true
        modifications['days'] = 0
    
    return modifications


def get_modifications(card_data: Dict, choice: int) -> Optional[Dict]:
    """
    Get modification parameters based on choice.
    
    Args:
        card_data: Original card data
        choice: Menu choice
        
    Returns:
        Dictionary of modifications or None
    """
    modifications = {}
    
    try:
        if choice == 1:
            # Exact clone - no modifications
            print("\n📋 Creating exact clone...")
            return modifications
        
        elif choice == 2:
            # Modify Card ID
            current = card_data.get('id', 'unknown')
            print(f"\nCurrent Card ID: {current}")
            new_id = get_user_choice("Enter new Card ID (0-255, or -1 to cancel): ", 255)
            if new_id == -1:
                return None
            modifications['id'] = new_id
        
        elif choice == 3:
            # Modify Sequence
            current = card_data.get('seq_combo', 'unknown')
            print(f"\nCurrent Sequence/Combination: {current}")
            new_seq = get_user_choice("Enter new Sequence (0-4095, or -1 to cancel): ", 4095)
            if new_seq == -1:
                return None
            modifications['seq_combo'] = new_seq
        
        elif choice == 4:
            # Extend expiration
            current = card_data.get('expire', 'unknown')
            print(f"\nCurrent expiration: {current}")
            days = get_user_choice("Extend by how many days? (1-365, or -1 to cancel): ", 365)
            if days == -1:
                return None
            
            # Parse current date and add days
            try:
                if current and current != 'unknown':
                    current_date = datetime.fromisoformat(current.replace('T', ' '))
                else:
                    current_date = datetime.now()
                
                new_date = current_date + timedelta(days=days)
                modifications['expire'] = new_date.strftime("%Y-%m-%dT%H:%M")
                print(f"  New expiration: {modifications['expire']}")
            except Exception as e:
                print(f"Error parsing date: {e}")
                return None
        
        elif choice == 5:
            # Modify Card Level
            current = card_data.get('level', 'unknown')
            print(f"\nCurrent Card Level: {current}")
            new_level = get_user_choice("Enter new Card Level (0-255, or -1 to cancel): ", 255)
            if new_level == -1:
                return None
            modifications['level'] = new_level
        
        elif choice == 6:
            # Modify Card Type
            current = card_data.get('type', 'unknown')
            print(f"\nCurrent Card Type: {current}")
            new_type = get_user_choice("Enter new Card Type (0-255, or -1 to cancel): ", 255)
            if new_type == -1:
                return None
            modifications['type'] = new_type
        
        elif choice == 7:
            # Modify Opening Bits
            current = card_data.get('open', 'unknown')
            print(f"\nCurrent Opening Bits: {current}")
            new_open = get_user_choice("Enter new Opening Bits (0-255, or -1 to cancel): ", 255)
            if new_open == -1:
                return None
            modifications['open'] = new_open
        
        elif choice == 8:
            # Modify Lock ID
            current = card_data.get('lock_id', 'unknown')
            print(f"\nCurrent Lock ID: {current}")
            new_lock = get_user_choice("Enter new Lock ID (0-65535, or -1 to cancel): ", 65535)
            if new_lock == -1:
                return None
            modifications['lock_id'] = new_lock
        
        elif choice == 9:
            # Modify Pass Number
            current = card_data.get('pass_num', 'unknown')
            print(f"\nCurrent Pass Number: {current}")
            new_pass = get_user_choice("Enter new Pass Number (0-255, or -1 to cancel): ", 255)
            if new_pass == -1:
                return None
            modifications['pass_num'] = new_pass
        
        elif choice == 10:
            # Modify Deadbolt Override
            current = card_data.get('deadbolt', 'unknown')
            print(f"\nCurrent Deadbolt Override: {current}")
            new_deadbolt = get_user_choice("Enter new Deadbolt Override (0-255, or -1 to cancel): ", 255)
            if new_deadbolt == -1:
                return None
            modifications['deadbolt'] = new_deadbolt
        
        elif choice == 11:
            # Modify Restricted Days
            current = card_data.get('days', 'unknown')
            print(f"\nCurrent Restricted Days: {current}")
            new_days = get_user_choice("Enter new Restricted Days (0-255, or -1 to cancel): ", 255)
            if new_days == -1:
                return None
            modifications['days'] = new_days
        
        elif choice == 12:
            # Modify Property ID
            current = card_data.get('prop_id', 'unknown')
            print(f"\nCurrent Property ID: {current}")
            new_prop = get_user_choice("Enter new Property ID (0-16777215, or -1 to cancel): ", 16777215)
            if new_prop == -1:
                return None
            modifications['prop_id'] = new_prop
        
        elif choice == 13:
            # Modify Creation Date
            current = card_data.get('created', 'unknown')
            print(f"\nCurrent Creation Date: {current}")
            print("Enter new creation date (YYYY-MM-DDTHH:mm)")
            new_date = input("Date: ").strip()
            if not new_date:
                return None
            modifications['created'] = new_date
        
        elif choice == 14:
            # Resequence Key
            print("\n📋 Creating Resequence Key...")
            modifications = create_special_key(card_data, 'resequence')
        
        elif choice == 15:
            # Emergency Key
            print("\n📋 Creating Emergency Key...")
            modifications = create_special_key(card_data, 'emergency')
        
        elif choice == 16:
            # Primary Programming Key
            print("\n📋 Creating Primary Programming Key (PPK)...")
            modifications = create_special_key(card_data, 'primary_program')
        
        elif choice == 17:
            # Secondary Programming Key
            print("\n📋 Creating Secondary Programming Key (SPK)...")
            modifications = create_special_key(card_data, 'secondary_program')
        
        elif choice == 18:
            # Clock Date Key
            print("\n📋 Creating Clock Date Key...")
            modifications = create_special_key(card_data, 'clock_date')
        
        elif choice == 19:
            # Clock Time Key
            print("\n📋 Creating Clock Time Key...")
            modifications = create_special_key(card_data, 'clock_time')
        
        elif choice == 20:
            # Clock Run Key
            print("\n📋 Creating Clock Run Key...")
            modifications = create_special_key(card_data, 'clock_run')
        
        elif choice == 21:
            # Battery Disconnect Key
            print("\n📋 Creating Battery Disconnect Key...")
            modifications = create_special_key(card_data, 'battery_disconnect')
        
        elif choice == 22:
            # Enable Latch Key
            print("\n📋 Creating Enable Latch Key...")
            modifications = create_special_key(card_data, 'enable_latch')
        
        elif choice == 23:
            # Disable Latch Key
            print("\n📋 Creating Disable Latch Key...")
            modifications = create_special_key(card_data, 'disable_latch')
        
        elif choice == 24:
            # Interrogation Key
            print("\n📋 Creating Interrogation Key...")
            modifications = create_special_key(card_data, 'interrogation')
        
        elif choice == 25:
            # LED Diagnostics Key
            print("\n📋 Creating LED Diagnostics Key...")
            modifications = create_special_key(card_data, 'led_diagnostics')
        
        elif choice == 26:
            # EPROM Version Key
            print("\n📋 Creating EPROM Version Key...")
            modifications = create_special_key(card_data, 'eprom_version')
        
        elif choice == 27:
            # Low Battery Status Key
            print("\n📋 Creating Low Battery Status Key...")
            modifications = create_special_key(card_data, 'low_battery_status')
        
        elif choice == 28:
            # Erase Lock Memory Key
            print("\n📋 Creating Erase Lock Memory Key...")
            modifications = create_special_key(card_data, 'erase_lock_memory')
        
        elif choice == 29:
            # E2 Changes Key
            print("\n📋 Creating E2 Changes Key...")
            modifications = create_special_key(card_data, 'e2_changes')
        
        elif choice == 30:
            # Deadbolt Switch Status Key
            print("\n📋 Creating Deadbolt Switch Status Key...")
            modifications = create_special_key(card_data, 'deadbolt_switch_status')
        
        elif choice == 31:
            # Knob Switch Status Key
            print("\n📋 Creating Knob Switch Status Key...")
            modifications = create_special_key(card_data, 'knob_switch_status')
        
        elif choice == 32:
            # Latch Switch Status Key
            print("\n📋 Creating Latch Switch Status Key...")
            modifications = create_special_key(card_data, 'latch_switch_status')
        
        elif choice == 33:
            # Custom modifications
            print("\n📋 Custom Modification - Choose fields to modify")
            print("(Press Enter to skip a field)")
            
            field_prompt = input("\nModify Card Level? (y/n): ").strip().lower()
            if field_prompt == 'y':
                current = card_data.get('level', 'unknown')
                print(f"Current: {current}")
                val = get_user_choice("Enter new value (0-255, or -1 to skip): ", 255)
                if val != -1:
                    modifications['level'] = val
            
            field_prompt = input("\nModify Card Type? (y/n): ").strip().lower()
            if field_prompt == 'y':
                current = card_data.get('type', 'unknown')
                print(f"Current: {current}")
                val = get_user_choice("Enter new value (0-255, or -1 to skip): ", 255)
                if val != -1:
                    modifications['type'] = val
            
            field_prompt = input("\nModify Card ID? (y/n): ").strip().lower()
            if field_prompt == 'y':
                current = card_data.get('id', 'unknown')
                print(f"Current: {current}")
                val = get_user_choice("Enter new value (0-255, or -1 to skip): ", 255)
                if val != -1:
                    modifications['id'] = val
            
            field_prompt = input("\nModify Sequence/Combination? (y/n): ").strip().lower()
            if field_prompt == 'y':
                current = card_data.get('seq_combo', 'unknown')
                print(f"Current: {current}")
                val = get_user_choice("Enter new value (0-4095, or -1 to skip): ", 4095)
                if val != -1:
                    modifications['seq_combo'] = val
            
            field_prompt = input("\nModify Lock ID? (y/n): ").strip().lower()
            if field_prompt == 'y':
                current = card_data.get('lock_id', 'unknown')
                print(f"Current: {current}")
                val = get_user_choice("Enter new value (0-65535, or -1 to skip): ", 65535)
                if val != -1:
                    modifications['lock_id'] = val
            
            field_prompt = input("\nModify Property ID? (y/n): ").strip().lower()
            if field_prompt == 'y':
                current = card_data.get('prop_id', 'unknown')
                print(f"Current: {current}")
                val = get_user_choice("Enter new value (0-16777215, or -1 to skip): ", 16777215)
                if val != -1:
                    modifications['prop_id'] = val
            
            if not modifications:
                print("\n✗ No modifications specified")
                return None
        
        else:
            print("Invalid choice")
            return None
        
        return modifications
        
    except Exception as e:
        print(f"\n✗ Error getting modifications: {e}")
        return None


def print_card_info(card_data: Dict, title: str = "CARD INFORMATION"):
    """Print formatted card information."""
    print("\n" + "=" * 80)
    print(f" {title:^78} ")
    print("=" * 80)
    
    if 'level' in card_data:
        print(f"  Card Level:             {card_data['level']}")
    if 'type' in card_data:
        print(f"  Card Type:              {card_data['type']}")
    if 'id' in card_data:
        print(f"  Card ID:                {card_data['id']}")
    if 'open' in card_data:
        print(f"  Opening Bits:           {card_data['open']}")
    if 'lock_id' in card_data:
        print(f"  Lock ID:                {card_data['lock_id']}")
    if 'pass_num' in card_data:
        print(f"  Pass Number:            {card_data['pass_num']}")
    if 'seq_combo' in card_data:
        print(f"  Sequence/Combination:   {card_data['seq_combo']}")
    if 'deadbolt' in card_data:
        print(f"  Deadbolt Override:      {card_data['deadbolt']}")
    if 'days' in card_data:
        print(f"  Restricted Days:        {card_data['days']}")
    if 'expire' in card_data:
        print(f"  Expire Date:            {card_data['expire']}")
    if 'created' in card_data:
        print(f"  Creation Date:          {card_data['created']}")
    if 'prop_id' in card_data:
        print(f"  Property ID:            {card_data['prop_id']}")
    if 'checksum' in card_data:
        status = "(ok)" if card_data.get('checksum_ok') else "(bad)"
        print(f"  Checksum:               0x{card_data['checksum']} {status}")
    if 'encrypted' in card_data:
        print(f"  Encrypted Data:         {card_data['encrypted']}")
    
    print("=" * 80)


def main_workflow(pm3_client=None):
    """Main workflow using built-in Proxmark3 commands."""
    print("\n" + "=" * 80)
    print(" " * 15 + "SAFLOK CARD CLONER - BUILT-IN COMMANDS")
    print("=" * 80)
    print("\nThis script uses Proxmark3's built-in Saflok commands:")
    print("  • hf saflok read      - Read and decrypt card")
    print("  • hf saflok modify    - Modify card fields")
    print("  • hf saflok provision - Write card")
    print("\nNo manual encryption/decryption needed!")
    print("=" * 80)
    
    # Initialize controller
    pm3 = Proxmark3Saflok(pm3_client)
    
    # Main loop
    while True:
        # Step 1: Read source card
        print("\n" + "=" * 80)
        print("STEP 1: READ SOURCE CARD")
        print("=" * 80)
        print("\nPlace source Saflok card on reader...")
        input("Press Enter when ready...")
        
        source_card = pm3.read_card()
        if not source_card:
            print("\n✗ Failed to read source card")
            retry = input("\nTry again? (Y/n): ").strip().lower()
            if retry and retry != 'y':
                break
            continue
        
        print_card_info(source_card, "SOURCE CARD")
        
        # Step 2: Select operation
        display_menu()
        choice = get_user_choice("\nEnter your choice (0-34): ", 34)
        
        if choice == 0:
            print("\nExiting...")
            break
        
        # Handle erase option separately
        if choice == 34:
            print("\n" + "=" * 80)
            print("ERASE CARD TO FACTORY DEFAULT")
            print("=" * 80)
            print("\n⚠️  WARNING: This will permanently erase ALL data on the card!")
            print("\nPlace the card you want to erase on the reader...")
            
            confirm = input("\n⚠️  Type 'ERASE' to confirm: ").strip()
            if confirm != 'ERASE':
                print("Erase cancelled.")
                continue
            
            input("Press Enter when card is ready...")
            
            success = pm3.wipe_card()
            if success:
                print("\n✓ Card erased successfully!")
            else:
                print("\n✗ Erase failed!")
            
            another = input("\nDo something else? (Y/n): ").strip().lower()
            if another and another != 'y':
                break
            continue
        
        # Get modifications
        modifications = get_modifications(source_card, choice)
        if modifications is None:
            print("\n✗ Operation cancelled")
            retry = input("\nTry again? (Y/n): ").strip().lower()
            if retry and retry != 'y':
                break
            continue
        
        # Step 4: Modify card data (if needed)
        encrypted_data = source_card['encrypted']
        
        if modifications:
            modified_data = pm3.modify_card(encrypted_data, modifications)
            if not modified_data:
                print("\n✗ Failed to modify card data")
                retry = input("\nTry again? (Y/n): ").strip().lower()
                if retry and retry != 'y':
                    break
                continue
            
            encrypted_data = modified_data
            print("\n✓ Card data modified!")
            
            # Show what was changed
            print("\n📋 Modifications:")
            for key, value in modifications.items():
                print(f"  {key}: {value}")
        else:
            print("\n✓ Using original card data (exact clone)")
        
        # Confirm before writing
        proceed = input("\nProceed to write this card? (Y/n): ").strip().lower()
        if proceed and proceed != 'y':
            print("Write cancelled.")
            another = input("\nCreate another card? (Y/n): ").strip().lower()
            if another and another != 'y':
                break
            continue
        
        # Step 5: Write to destination card
        print("\n" + "=" * 80)
        print("STEP 2: WRITE TO DESTINATION CARD")
        print("=" * 80)
        print("\nRemove source card and place blank destination card on reader...")
        input("Press Enter when ready...")
        
        success = pm3.provision_card(encrypted_data)
        if not success:
            print("\n✗ Write failed!")
            retry = input("\nTry again? (Y/n): ").strip().lower()
            if retry and retry != 'y':
                break
            continue
        
        # Step 6: Verify
        print("\n" + "=" * 80)
        print("STEP 3: VERIFY CARD")
        print("=" * 80)
        
        verified = pm3.verify_card()
        
        if verified:
            print("\n" + "=" * 80)
            print(" " * 30 + "✓ SUCCESS!")
            print("=" * 80)
            print("\nCard has been successfully created and verified!")
            print("=" * 80)
        else:
            print("\n" + "=" * 80)
            print(" " * 28 + "⚠ VERIFICATION FAILED")
            print("=" * 80)
            print("\nThe card was written but verification failed.")
            print("The card may not work correctly.")
            print("=" * 80)
        
        # Ask if user wants to create another
        another = input("\nCreate another card? (Y/n): ").strip().lower()
        if another and another != 'y':
            break
    
    print("\n" + "=" * 80)
    print("Thank you for using Saflok Card Cloner!")
    print("=" * 80)
    return True


def main():
    """Main entry point."""
    if len(sys.argv) > 1:
        if sys.argv[1] in ['-h', '--help']:
            print(__doc__)
            sys.exit(0)
        pm3_client = sys.argv[1]
    else:
        pm3_client = None
    
    try:
        main_workflow(pm3_client)
    except KeyboardInterrupt:
        print("\n\nInterrupted by user. Exiting...")
        sys.exit(0)
    except Exception as e:
        print(f"\n✗ Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
