# Saflok Card Cloner

A complete toolkit for reading, modifying, and cloning Saflok hotel key cards using Proxmark3 with Iceman/RRG firmware.

## Overview

This project provides Python scripts to interact with Saflok RFID hotel lock systems using the Proxmark3's built-in Saflok commands. It allows you to:

- Read and decrypt Saflok cards
- Create exact clones
- Modify card properties (ID, sequence, expiration dates, etc.)
- Generate special system keys (emergency, programming, diagnostic keys)
- Write modified cards to blank MIFARE Classic 1K cards

## Features

### Card Cloning & Modification
- **Exact Clone** - Create a 1:1 copy of any Saflok card
- **Modify Card Fields** - Change Card ID, Sequence, Lock ID, expiration dates, and more
- **Extend Expiration** - Add days to card expiration dates
- **Custom Modifications** - Modify multiple fields at once

### Special System Keys
- **Resequence Key** - Reset lock sequence
- **Emergency Key** - Emergency override access
- **Primary Programming Key (PPK)** - Master programming key
- **Secondary Programming Key (SPK)** - Secondary programming access

### Clock & Control Keys
- Clock Date/Time/Run Keys - Set lock clock
- Battery Disconnect Key - Disconnect battery
- Enable/Disable Latch Keys - Control latch behavior

### Diagnostic Keys
- Interrogation Key - Query lock status
- LED Diagnostics Key - LED testing
- EPROM Version Key - Check firmware version
- Low Battery Status Key - Battery status check

### Advanced Keys
- Erase Lock Memory Key - Wipe lock memory
- E2 Changes Key - EEPROM modifications
- Deadbolt/Knob/Latch Switch Status Keys - Check switch states

## Requirements

### Hardware
- **Proxmark3** (RDV4.0 or compatible) with Iceman/RRG firmware
- **Source Saflok card** - A valid hotel key card to read
- **Blank MIFARE Classic 1K cards** - For writing clones

### Software
- Python 3.6+
- Proxmark3 client (`pm3`) installed and in PATH or at `~/proxmark3/pm3`
- Linux/Unix environment (tested on Ubuntu/Debian)

## Installation

1. **Clone this repository:**
```bash
git clone https://github.com/vinivius/proxmark_clone_saflok.git
cd proxmark_clone_saflok
```

2. **Ensure Proxmark3 is installed:**
```bash
# Test Proxmark3 connection
~/proxmark3/pm3 -c "hw version"
```

3. **No Python dependencies required** - Uses only standard library modules

## Usage

### Quick Start - Built-in Commands (Recommended)

The `saflok_builtin_clone.py` script uses Proxmark3's built-in Saflok commands for everything:

```bash
python3 saflok_builtin_clone.py
```

**Workflow:**
1. Place source card on Proxmark3 → Press Enter
2. Script reads and displays card info
3. Choose operation from menu (1-34)
4. For modifications, enter new values when prompted
5. Place blank card on Proxmark3 → Press Enter
6. Script writes and verifies the new card

**Press Enter** at all prompts to accept defaults (Yes/continue).

### Menu Options

```
BASIC CLONING:
  1. Exact Clone
  2. Modify Card ID
  3. Modify Sequence/Combination
  4. Extend Expiration Date

ADVANCED MODIFICATIONS:
  5-13. Modify individual fields (Level, Type, Opening Bits, etc.)

SPECIAL SYSTEM KEYS:
  14. Resequence Key
  15. Emergency Key
  16. Primary Programming Key (PPK)
  17. Secondary Programming Key (SPK)

CLOCK & CONTROL KEYS:
  18-23. Clock Date/Time/Run, Battery Disconnect, Latch control

DIAGNOSTIC KEYS:
  24-27. Interrogation, LED Diagnostics, EPROM Version, Battery Status

ADVANCED KEYS:
  28-32. Erase Memory, E2 Changes, Switch Status keys

CARD MANAGEMENT:
  33. Custom Modification (multiple fields)
  34. Erase Card (factory reset)
```

### Manual Encryption/Decryption Script

For advanced users who need manual control:

```bash
python3 proxmark_clone_saflok.py
```

This script provides lower-level control with manual encryption/decryption using Python libraries.

## Examples

### Example 1: Clone a Card with New ID

```bash
python3 saflok_builtin_clone.py
# 1. Read source card
# 2. Select option "2. Modify Card ID"
# 3. Enter new ID (e.g., 5)
# 4. Place blank card and confirm
```

### Example 2: Create Emergency Key

```bash
python3 saflok_builtin_clone.py
# 1. Read source card
# 2. Select option "15. Emergency Key"
# 3. Place blank card and confirm
# Result: Emergency override key (Level 13)
```

### Example 3: Extend Expiration by 30 Days

```bash
python3 saflok_builtin_clone.py
# 1. Read source card
# 2. Select option "4. Extend Expiration Date"
# 3. Enter days to extend (e.g., 30)
# 4. Place blank card and confirm
```

## How It Works

### Proxmark3 Built-in Commands

The script uses three main Proxmark3 commands:

1. **`hf saflok read`** - Reads card and displays decrypted data
2. **`hf saflok modify`** - Modifies card fields (Card ID, Level, Sequence, etc.)
3. **`hf saflok provision`** - Writes encrypted data to blank card

All encryption/decryption is handled by the Proxmark3 firmware automatically.

### Card Structure

Saflok cards use MIFARE Classic 1K with:
- **Sector 0, Blocks 1-2** - Saflok data (32 bytes total)
- **First 17 bytes** - Encrypted basic access data
- **Remaining 15 bytes** - Additional data (property ID, dates, etc.)
- **Sector trailer** - Keys derived from card UID

### Security Notes

- Keys are generated from the card UID using Saflok's algorithm
- The Proxmark3 firmware implements the full Saflok protocol
- Each card is encrypted with UID-specific keys
- Checksum is automatically calculated and validated

## Saflok Key Levels

| Level | Name | Description |
|-------|------|-------------|
| 0 | Guest Key | Standard room key |
| 1 | Resequence | Reset lock sequence |
| 2 | Connectors | Connector keys |
| 3 | Suite | Suite access |
| 13 | Emergency | Emergency override |
| 14 | Electronic Lockout | Lockout mode |
| 15 | Secondary Programming | SPK |
| 16 | Primary Programming | PPK |

## Troubleshooting

### Card Not Reading

```bash
# Check if card is detected
~/proxmark3/pm3 -c "hf 14a info"

# Try autopwn to get keys
~/proxmark3/pm3 -c "hf mf autopwn"
```

### Write Fails

- Ensure blank card is truly blank (or use option 34 to erase first)
- Check card is MIFARE Classic 1K (not 4K or Ultralight)
- Verify Proxmark3 is properly connected

### Checksum Errors

The Proxmark3 firmware automatically calculates checksums. If you see checksum errors after writing, the card may not be properly formatted.

### Custom PM3 Path

```bash
# Specify custom Proxmark3 path
python3 saflok_builtin_clone.py /path/to/pm3
```

## File Structure

```
proxmark_clone_saflok/
├── saflok_builtin_clone.py    # Main script (built-in commands)
├── proxmark_clone_saflok.py   # Advanced script (manual control)
├── saflok_parser.py            # Encryption/decryption library
└── README.md                   # This file
```

## Compatibility

- **Tested on:** Proxmark3 RDV4.0, Easy, RDV2
- **Firmware:** Iceman/RRG firmware v4.x
- **Cards:** MIFARE Classic 1K (Saflok compatible)
- **Python:** 3.6+ (tested on 3.8, 3.9, 3.10)
- **OS:** Linux (Ubuntu 20.04+, Debian 10+)

## Legal & Ethical Considerations

⚠️ **Important:** This tool is for **educational, research, and authorized testing purposes only**.

- Only use on cards you own or have explicit permission to clone
- Unauthorized access to hotel systems is illegal
- Respect all applicable laws and regulations
- This tool is intended for security researchers and penetration testers
- Always obtain proper authorization before testing

The authors assume no liability for misuse of this software.

## Credits

- **Proxmark3 Team** - For the amazing hardware and firmware
- **Iceman** - For the Iceman/RRG firmware with Saflok support
- **Saflok Research Community** - For protocol documentation
- Original C implementation: [thrive-vulnerability](https://github.com/kosovo0275/thrive-vulnerability)

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is provided for educational purposes. Use responsibly and legally.

## Support

For issues, questions, or contributions:
- Open an issue on GitHub
- Check Proxmark3 forums for firmware questions
- Ensure you're using the latest Iceman/RRG firmware

## Changelog

### Version 1.0 (2025-10-24)
- Initial release
- Built-in Proxmark3 command support
- All 19 special key types implemented
- Interactive menu system
- Automatic checksum handling
- Card verification after writing

---

**Remember:** Always use this tool ethically and legally. Unauthorized access to security systems is a crime.
