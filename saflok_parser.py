#!/usr/bin/env python3
"""
Saflok NFC Card Parser

A Python implementation of the Saflok card parsing functionality from the Flipper Zero repo.
This script reads .nfc files and parses Saflok card data just like the saflok_parse function.

Based on the C implementation from the Flipper Zero project.
"""

import sys
import struct
from typing import Dict, List, Tuple, Optional
from datetime import datetime


# Constants from the C code
MAGIC_TABLE_SIZE = 192
KEY_LENGTH = 6
UID_LENGTH = 4
CHECK_SECTOR = 1
BASIC_ACCESS_BYTE_NUM = 17
SAFLOK_YEAR_OFFSET = 1980

# Key levels mapping
KEY_LEVELS = {
    1: "Guest Key",
    2: "Connectors", 
    3: "Suite",
    4: "Limited Use",
    5: "Failsafe",
    6: "Inhibit",
    7: "Pool/Meeting Master",
    8: "Housekeeping",
    9: "Floor Key",
    10: "Section Key",
    11: "Rooms Master",
    12: "Grand Master",
    13: "Emergency",
    14: "Electronic Lockout",
    15: "Secondary Programming Key (SPK)",
    16: "Primary Programming Key (PPK)",
}

# Weekdays
WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

# Sub functions mapping
SUB_FUNCTIONS = {
    0: "Normal",
    1: "Resequence", 
    2: "Pass",
    3: "Lockout",
    4: "Update",
    5: "Emergency",
    6: "Programming"
}

# Magic table for key generation
MAGIC_TABLE = [
    0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0xF0, 0x57, 0xB3, 0x9E, 0xE3, 0xD8, 0x00, 0x00, 0xAA,
    0x00, 0x00, 0x00, 0x96, 0x9D, 0x95, 0x4A, 0xC1, 0x57, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00,
    0x8F, 0x43, 0x58, 0x0D, 0x2C, 0x9D, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0xFF, 0xCC, 0xE0,
    0x05, 0x0C, 0x43, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0x34, 0x1B, 0x15, 0xA6, 0x90, 0xCC,
    0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0x89, 0x58, 0x56, 0x12, 0xE7, 0x1B, 0x00, 0x00, 0xAA,
    0x00, 0x00, 0x00, 0xBB, 0x74, 0xB0, 0x95, 0x36, 0x58, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00,
    0xFB, 0x97, 0xF8, 0x4B, 0x5B, 0x74, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0xC9, 0xD1, 0x88,
    0x35, 0x9F, 0x92, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0x8F, 0x92, 0xE9, 0x7F, 0x58, 0x97,
    0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0x16, 0x6C, 0xA2, 0xB0, 0x9F, 0xD1, 0x00, 0x00, 0xAA,
    0x00, 0x00, 0x00, 0x27, 0xDD, 0x93, 0x10, 0x1C, 0x6C, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00,
    0xDA, 0x3E, 0x3F, 0xD6, 0x49, 0xDD, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0x58, 0xDD, 0xED,
    0x07, 0x8E, 0x3E, 0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0x5C, 0xD0, 0x05, 0xCF, 0xD9, 0x07,
    0x00, 0x00, 0xAA, 0x00, 0x00, 0x00, 0x11, 0x8D, 0xD0, 0x01, 0x87, 0xD0
]

# Decode lookup table for decryption
C_A_DECODE = [
    0xEA, 0x0D, 0xD9, 0x74, 0x4E, 0x28, 0xFD, 0xBA, 0x7B, 0x98, 0x87, 0x78, 0xDD, 0x8D, 0xB5,
    0x1A, 0x0E, 0x30, 0xF3, 0x2F, 0x6A, 0x3B, 0xAC, 0x09, 0xB9, 0x20, 0x6E, 0x5B, 0x2B, 0xB6,
    0x21, 0xAA, 0x17, 0x44, 0x5A, 0x54, 0x57, 0xBE, 0x0A, 0x52, 0x67, 0xC9, 0x50, 0x35, 0xF5,
    0x41, 0xA0, 0x94, 0x60, 0xFE, 0x24, 0xA2, 0x36, 0xEF, 0x1E, 0x6B, 0xF7, 0x9C, 0x69, 0xDA,
    0x9B, 0x6F, 0xAD, 0xD8, 0xFB, 0x97, 0x62, 0x5F, 0x1F, 0x38, 0xC2, 0xD7, 0x71, 0x31, 0xF0,
    0x13, 0xEE, 0x0F, 0xA3, 0xA7, 0x1C, 0xD5, 0x11, 0x4C, 0x45, 0x2C, 0x04, 0xDB, 0xA6, 0x2E,
    0xF8, 0x64, 0x9A, 0xB8, 0x53, 0x66, 0xDC, 0x7A, 0x5D, 0x03, 0x07, 0x80, 0x37, 0xFF, 0xFC,
    0x06, 0xBC, 0x26, 0xC0, 0x95, 0x4A, 0xF1, 0x51, 0x2D, 0x22, 0x18, 0x01, 0x79, 0x5E, 0x76,
    0x1D, 0x7F, 0x14, 0xE3, 0x9E, 0x8A, 0xBB, 0x34, 0xBF, 0xF4, 0xAB, 0x48, 0x63, 0x55, 0x3E,
    0x56, 0x8C, 0xD1, 0x12, 0xED, 0xC3, 0x49, 0x8E, 0x92, 0x9D, 0xCA, 0xB1, 0xE5, 0xCE, 0x4D,
    0x3F, 0xFA, 0x73, 0x05, 0xE0, 0x4B, 0x93, 0xB2, 0xCB, 0x08, 0xE1, 0x96, 0x19, 0x3D, 0x83,
    0x39, 0x75, 0xEC, 0xD6, 0x3C, 0xD0, 0x70, 0x81, 0x16, 0x29, 0x15, 0x6C, 0xC7, 0xE7, 0xE2,
    0xF6, 0xB7, 0xE8, 0x25, 0x6D, 0x3A, 0xE6, 0xC8, 0x99, 0x46, 0xB0, 0x85, 0x02, 0x61, 0x1B,
    0x8B, 0xB3, 0x9F, 0x0B, 0x2A, 0xA8, 0x77, 0x10, 0xC1, 0x88, 0xCC, 0xA4, 0xDE, 0x43, 0x58,
    0x23, 0xB4, 0xA1, 0xA5, 0x5C, 0xAE, 0xA9, 0x7E, 0x42, 0x40, 0x90, 0xD2, 0xE9, 0x84, 0xCF,
    0xE4, 0xEB, 0x47, 0x4F, 0x82, 0xD4, 0xC5, 0x8F, 0xCD, 0xD3, 0x86, 0x00, 0x59, 0xDF, 0xF2,
    0x0C, 0x7C, 0xC6, 0xBD, 0xF9, 0x7D, 0xC4, 0x91, 0x27, 0x89, 0x32, 0x72, 0x33, 0x65, 0x68,
    0xAF
]


def generate_saflok_key(uid: bytes) -> bytes:
    """
    Generate a Saflok key from UID using the magic table algorithm.
    
    Args:
        uid: 4-byte UID
        
    Returns:
        6-byte key
    """
    if len(uid) != UID_LENGTH:
        raise ValueError(f"UID must be {UID_LENGTH} bytes")
    
    magic_byte = (uid[3] >> 4) + (uid[2] >> 4) + (uid[0] & 0x0F)
    magickal_index = (magic_byte & 0x0F) * 12 + 11
    
    temp_key = [magic_byte, uid[0], uid[1], uid[2], uid[3], magic_byte]
    carry_sum = 0
    
    for i in range(KEY_LENGTH - 1, -1, -1):
        keysum = temp_key[i] + MAGIC_TABLE[magickal_index] + carry_sum
        temp_key[i] = keysum & 0xFF
        carry_sum = keysum >> 8
        magickal_index -= 1
    
    return bytes(temp_key)


def decrypt_card(str_card: bytes, length: int) -> bytes:
    """
    Decrypt card data using the c_aDecode lookup table and bit rotation.
    
    Args:
        str_card: Encrypted card data 
        length: Length of data to decrypt
        
    Returns:
        Decrypted card data
    """
    decrypted_card = [0] * length
    
    # First pass - lookup table decryption
    for i in range(length):
        num = C_A_DECODE[str_card[i]] - (i + 1)
        if num < 0:
            num += 256
        decrypted_card[i] = num
    
    # Handle special case for 17-byte data
    b2 = 0
    if length == 17:
        b = decrypted_card[10]
        b2 = b & 1
    
    # Second pass - bit rotation
    for num2 in range(length, 0, -1):
        b = decrypted_card[num2 - 1]
        for num3 in range(8, 0, -1):
            num4 = num2 + num3
            if num4 > length:
                num4 -= length
            
            b3 = decrypted_card[num4 - 1]
            b4 = (b3 & 0x80) >> 7
            b3 = ((b3 << 1) & 0xFF) | b2
            b2 = (b & 0x80) >> 7
            b = ((b << 1) & 0xFF) | b4
            decrypted_card[num4 - 1] = b3
        
        decrypted_card[num2 - 1] = b
    
    return bytes(decrypted_card)


def calculate_checksum(data: bytes) -> int:
    """
    Calculate checksum for card data.
    
    Args:
        data: Card data (17 bytes)
        
    Returns:
        Calculated checksum
    """
    total = sum(data[:-1])  # Sum all bytes except the last one
    return (255 - (total & 0xFF)) & 0xFF


def encrypt_card(plain_card: bytes, length: int) -> bytes:
    """
    Encrypt card data using the exact inverse of the decrypt_card algorithm.
    
    This function uses an optimized search algorithm to find the correct 
    encrypted input that, when decrypted, produces the desired plain_card output.
    The bit rotation algorithm is mathematically complex to reverse, so we use
    an efficient hill-climbing search with multiple restarts.
    
    Args:
        plain_card: Decrypted card data to encrypt
        length: Length of the data
        
    Returns:
        Encrypted card data, or None if no solution found
    """
    import random
    
    def apply_bit_rotation_step(data: bytes, length: int) -> bytes:
        """Apply only the bit rotation part of the decrypt algorithm."""
        decrypted_card = list(data)
        
        b2 = 0
        if length == 17:
            b = decrypted_card[10]
            b2 = b & 1
        
        for num2 in range(length, 0, -1):
            b = decrypted_card[num2 - 1]
            for num3 in range(8, 0, -1):
                num4 = num2 + num3
                if num4 > length:
                    num4 -= length
                # Ensure we never go below 1 or above length
                if num4 < 1:
                    num4 = length
                if num4 > length:
                    num4 = 1
                
                b3 = decrypted_card[num4 - 1]
                b4 = (b3 & 0x80) >> 7
                b3 = ((b3 << 1) & 0xFF) | b2
                b2 = (b & 0x80) >> 7
                b = ((b << 1) & 0xFF) | b4
                decrypted_card[num4 - 1] = b3
            
            decrypted_card[num2 - 1] = b
        
        return bytes(decrypted_card)
    
    def hamming_distance(a: bytes, b: bytes) -> int:
        """Calculate bit-wise Hamming distance between two byte arrays."""
        return sum(bin(x ^ y).count('1') for x, y in zip(a, b))
    
    def find_bit_rotation_input(target_output: bytes, length: int) -> bytes:
        """Find input that produces target_output when passed through bit rotation."""
        random.seed(42)  # Reproducible results
        
        best_candidate = None
        best_fitness = float('inf')
        
        # Try multiple random starting points
        for restart in range(50):
            current = bytes([random.randint(0, 255) for _ in range(length)])
            current_fitness = hamming_distance(apply_bit_rotation_step(current, length), target_output)
            
            # Hill climbing from this point
            for iteration in range(2000):
                improved = False
                
                # Try all single-bit mutations
                for byte_pos in range(length):
                    for bit_pos in range(8):
                        candidate = bytearray(current)
                        candidate[byte_pos] ^= (1 << bit_pos)
                        candidate = bytes(candidate)
                        
                        test_result = apply_bit_rotation_step(candidate, length)
                        fitness = hamming_distance(test_result, target_output)
                        
                        if fitness < current_fitness:
                            current = candidate
                            current_fitness = fitness
                            improved = True
                            
                            if fitness < best_fitness:
                                best_candidate = candidate
                                best_fitness = fitness
                                
                            if fitness == 0:
                                return candidate
                            break
                    if improved:
                        break
                
                if not improved:
                    break
        
        return best_candidate if best_fitness == 0 else None
    
    # Step 1: Create reverse lookup for the lookup table
    reverse_decode = [0] * 256  
    for i in range(256):
        reverse_decode[C_A_DECODE[i]] = i
    
    # Step 2: Find what input to bit rotation gives us plain_card
    bit_rotation_input = find_bit_rotation_input(plain_card, length)
    
    if not bit_rotation_input:
        return None
    
    # Step 3: Apply reverse lookup table
    encrypted_result = list(bit_rotation_input)
    for i in range(length):
        target_value = encrypted_result[i] + (i + 1)
        if target_value > 255:
            target_value -= 256
        encrypted_result[i] = reverse_decode[target_value]
    
    return bytes(encrypted_result)




# Test function for empirical research
def test_encrypt_decrypt_roundtrip():
    """Test function to verify the encryption/decryption round-trip functionality."""
    try:
        # Load test data
        uid, blocks = parse_nfc_file('Leo_1003.nfc')
        basic_access = bytearray(BASIC_ACCESS_BYTE_NUM)
        basic_access[:16] = blocks[1]
        basic_access[16] = blocks[2][0]
        
        print('Original encrypted data:')
        print(' '.join(f'{b:02X}' for b in basic_access))
        
        # Decrypt it
        decrypted = decrypt_card(basic_access, BASIC_ACCESS_BYTE_NUM)
        print('Decrypted data:')
        print(' '.join(f'{b:02X}' for b in decrypted))
        
        # Encrypt it back
        encrypted_result = encrypt_card(decrypted, BASIC_ACCESS_BYTE_NUM)
        
        if encrypted_result:
            print('Encrypted result:')
            print(' '.join(f'{b:02X}' for b in encrypted_result))
            
            # Test 1: Should match original
            matches_original = encrypted_result == bytes(basic_access)
            print('Encryption matches original:', matches_original)
            
            # Test 2: decrypt(encrypt(data)) == data
            test_decrypted = decrypt_card(encrypted_result, BASIC_ACCESS_BYTE_NUM)
            roundtrip_works = test_decrypted == decrypted
            print('decrypt(encrypt(data)) == data:', roundtrip_works)
            
            if matches_original and roundtrip_works:
                print('🎉 SUCCESS! Encryption/decryption round-trip works perfectly!')
                return True
            else:
                print('❌ Round-trip test failed.')
                return False
        else:
            print('❌ Encryption failed - no solution found.')
            return False
            
    except Exception as e:
        print(f'❌ Error during round-trip test: {e}')
        return False


def encode_saflok_data(card_data: dict) -> bytes:
    """
    Encode parsed Saflok card data back into raw 17-byte format.
    
    Args:
        card_data: Dictionary containing parsed card data fields
        
    Returns:
        17-byte encoded card data
    """
    encoded = bytearray(17)
    
    # Byte 0: Key level (bits 4-7), LED warning bit (bit 3), and sub function (bits 0-2)
    key_level = (card_data['key_level'] - 1) & 0x0F  # Convert from 1-16 to 0-15
    led_warning = card_data.get('led_warning', 0) & 0x01
    sub_function = card_data.get('sub_function', 0) & 0x07  # Ensure sub function is 0-7
    encoded[0] = (key_level << 4) | (led_warning << 3) | sub_function
    
    # Byte 1: Key ID
    encoded[1] = card_data['key_id'] & 0xFF
    
    # Byte 2 & 3: KeyRecord, including OpeningKey flag
    key_record = card_data['key_record'] & 0x7FFF
    opening_key = card_data.get('opening_key', 0) & 0x01
    encoded[2] = ((key_record >> 8) & 0x7F) | (opening_key << 7)
    encoded[3] = key_record & 0xFF
    
    # Byte 4: Reserved (could be used for additional data)
    encoded[4] = 0
    
    # Byte 5 & 6: EncryptSequence + Combination
    sequence_combination = card_data['sequence_combination'] & 0x0FFF
    encoded[5] = (sequence_combination >> 8) & 0x0F
    encoded[6] = sequence_combination & 0xFF
    
    # Byte 7: OverrideDeadbolt and Days
    override_deadbolt = card_data.get('override_deadbolt', 0) & 0x01
    restricted_weekday = encode_restricted_weekdays(card_data.get('restricted_weekdays', 'none'))
    encoded[7] = (override_deadbolt << 7) | (restricted_weekday & 0x7F)
    
    # Bytes 8-10: Expiry interval
    creation_year = card_data['creation_year']
    creation_month = card_data['creation_month']
    creation_day = card_data['creation_day']
    creation_hour = card_data['creation_hour']
    creation_minute = card_data['creation_minute']
    
    expire_year = card_data['expire_year']
    expire_month = card_data['expire_month']
    expire_day = card_data['expire_day']
    expire_hour = card_data['expire_hour']
    expire_minute = card_data['expire_minute']
    
    # Calculate intervals
    interval_year = expire_year - creation_year
    interval_month = expire_month - creation_month
    interval_day = expire_day - creation_day
    interval_hour = expire_hour
    interval_minute = expire_minute
    
    # Handle negative intervals
    if interval_month < 0:
        interval_month += 12
        interval_year -= 1
    if interval_day < 0:
        interval_day += 30  # Approximate
        interval_month -= 1
        if interval_month < 0:
            interval_month += 12
            interval_year -= 1
    
    encoded[8] = ((interval_year & 0x0F) << 4) | (interval_month & 0x0F)
    encoded[9] = ((interval_day & 0x1F) << 3) | ((interval_hour & 0x1C) >> 2)
    encoded[10] = ((interval_hour & 0x03) << 6) | (interval_minute & 0x3F)
    
    # Bytes 11-13: Creation date since 1980 Jan 1st
    year_since_1980 = creation_year - SAFLOK_YEAR_OFFSET
    encoded[11] = ((year_since_1980 & 0x0F) << 4) | (creation_month & 0x0F)
    encoded[12] = ((creation_day & 0x1F) << 3) | ((creation_hour & 0x1C) >> 2)
    encoded[13] = ((creation_hour & 0x03) << 6) | (creation_minute & 0x3F)
    
    # Bytes 14-15: Property number and year
    property_id = card_data['property_id'] & 0x0FFF
    encoded[14] = ((year_since_1980 & 0xF0)) | ((property_id >> 8) & 0x0F)
    encoded[15] = property_id & 0xFF
    
    # Byte 16: Checksum - calculated after all other bytes are set
    encoded[16] = calculate_checksum(bytes(encoded))
    
    return bytes(encoded)


def encode_restricted_weekdays(weekday_string: str) -> int:
    """
    Encode human-readable weekday string back to 7-bit value.
    
    Args:
        weekday_string: Human-readable string of restricted days
        
    Returns:
        7-bit value representing restricted days
    """
    if weekday_string == "weekdays":
        return 0b01111100
    elif weekday_string == "weekends":
        return 0b00000011
    elif weekday_string == "none":
        return 0
    else:
        # Parse individual days
        result = 0
        days = [day.strip() for day in weekday_string.split(',')]
        for day in days:
            if day in WEEKDAYS:
                bit_index = WEEKDAYS.index(day)
                result |= (0b01000000 >> bit_index)
        return result


def saflok_parse(uid: bytes, blocks: Dict[int, bytes]) -> Optional[str]:
    """
    Parse Saflok card data from NFC blocks.
    
    Args:
        uid: 4-byte UID
        blocks: Dictionary of block_number -> block_data
        
    Returns:
        Formatted string with parsed card data, or None if parsing failed
    """
    try:
        # Check if we have the required blocks (1 and 2)
        if 1 not in blocks or 2 not in blocks:
            return None
        
        # Extract basic access data from blocks 1 and 2
        basic_access = bytearray(BASIC_ACCESS_BYTE_NUM)
        basic_access[:16] = blocks[1]  # Block 1: 16 bytes
        basic_access[16] = blocks[2][0]  # Block 2: first byte only
        
        # Decrypt the basic access data
        decoded_ba = decrypt_card(basic_access, BASIC_ACCESS_BYTE_NUM)
        
        # Parse the decrypted data
        # Byte 0: Key level (bits 4-7), LED warning bit (bit 3), and sub function (bits 0-2)
        key_level = (decoded_ba[0] & 0xF0) >> 4
        led_warning = (decoded_ba[0] & 0x08) >> 3
        sub_function = decoded_ba[0] & 0x07  # Extract sub function from bits 0-2
        
        # Byte 1: Key ID
        key_id = decoded_ba[1]
        
        # Byte 2 & 3: KeyRecord, including OpeningKey flag
        key_record_high = decoded_ba[2] & 0x7F
        opening_key = (decoded_ba[2] & 0x80) >> 7
        key_record = (key_record_high << 8) | decoded_ba[3]
        
        # Byte 5 & 6: EncryptSequence + Combination
        sequence_combination_number = ((decoded_ba[5] & 0x0F) << 8) | decoded_ba[6]
        
        # Bytes 14-15: Property number and year
        creation_year_bits = (decoded_ba[14] & 0xF0)
        property_id = ((decoded_ba[14] & 0x0F) << 8) | decoded_ba[15]
        
        # Byte 7: OverrideDeadbolt and Days
        override_deadbolt = (decoded_ba[7] & 0x80) >> 7
        restricted_weekday = decoded_ba[7] & 0x7F
        
        # Parse restricted weekdays
        restricted_weekday_string = parse_restricted_weekdays(restricted_weekday)
        
        # Bytes 8-10: Expiry interval
        interval_year = (decoded_ba[8] >> 4)
        interval_month = decoded_ba[8] & 0x0F
        interval_day = (decoded_ba[9] >> 3) & 0x1F
        interval_hour = ((decoded_ba[9] & 0x07) << 2) | (decoded_ba[10] >> 6)
        interval_minute = decoded_ba[10] & 0x3F
        
        # Bytes 11-13: Creation date since 1980 Jan 1st
        creation_year = (creation_year_bits | ((decoded_ba[11] & 0xF0) >> 4)) + SAFLOK_YEAR_OFFSET
        creation_month = decoded_ba[11] & 0x0F
        creation_day = (decoded_ba[12] >> 3) & 0x1F
        creation_hour = ((decoded_ba[12] & 0x07) << 2) | (decoded_ba[13] >> 6)
        creation_minute = decoded_ba[13] & 0x3F
        
        # Calculate expiration date
        expire_year = creation_year + interval_year
        expire_month = creation_month + interval_month
        expire_day = creation_day + interval_day
        expire_hour = interval_hour
        expire_minute = interval_minute
        
        # Handle date rollover
        expire_year, expire_month, expire_day = handle_date_rollover(
            expire_year, expire_month, expire_day
        )
        
        # Byte 16: Checksum
        checksum = decoded_ba[16]
        checksum_calculated = calculate_checksum(decoded_ba)
        checksum_valid = (checksum_calculated == checksum)
        
        # Format the output
        result = []
        result.append("Saflok Card")
        result.append("=" * 40)
        
        key_level_name = KEY_LEVELS.get(key_level + 1, "Unknown")
        sub_function_name = SUB_FUNCTIONS.get(sub_function, "Unknown")
        result.append(f"Key Level: {key_level + 1}, {key_level_name}")
        result.append(f"Sub Function: {sub_function}, {sub_function_name}")
        result.append(f"LED Exp. Warning: {'Yes' if led_warning else 'No'}")
        result.append(f"Key ID: {key_id:02X}")
        result.append(f"Key Record: {key_record:04X}")
        result.append(f"Opening key: {'Yes' if opening_key else 'No'}")
        result.append(f"Seq. & Combination: {sequence_combination_number:04X}")
        result.append(f"Override Deadbolt: {'Yes' if override_deadbolt else 'No'}")
        result.append(f"Restricted Weekday: {restricted_weekday_string}")
        result.append(f"Valid Start Date:")
        result.append(f"{creation_year}-{creation_month:02d}-{creation_day:02d}")
        result.append(f"{creation_hour:02d}:{creation_minute:02d}:00")
        result.append(f"Expiration Date:")
        result.append(f"{expire_year}-{expire_month:02d}-{expire_day:02d}")
        result.append(f"{expire_hour:02d}:{expire_minute:02d}:00")
        result.append(f"Property Number: {property_id}")
        result.append(f"Checksum Valid: {'Yes' if checksum_valid else 'No'}")
        
        return "\n".join(result)
        
    except Exception as e:
        print(f"Error parsing Saflok data: {e}")
        return None


def parse_restricted_weekdays(restricted_weekday: int) -> str:
    """
    Parse restricted weekday bits into human-readable string.
    
    Args:
        restricted_weekday: 7-bit value representing restricted days
        
    Returns:
        Human-readable string of restricted days
    """
    restricted_days = []
    
    # Check each bit from Monday to Sunday
    for i in range(7):
        if restricted_weekday & (0b01000000 >> i):
            restricted_days.append(WEEKDAYS[i])
    
    # Special cases
    if restricted_weekday == 0b01111100:
        return "weekdays"
    elif restricted_weekday == 0b00000011:
        return "weekends"
    elif restricted_weekday == 0:
        return "none"
    else:
        return ", ".join(restricted_days)


def handle_date_rollover(year: int, month: int, day: int) -> Tuple[int, int, int]:
    """
    Handle month and day rollover for date calculations.
    
    Args:
        year: Year
        month: Month
        day: Day
        
    Returns:
        Tuple of corrected (year, month, day)
    """
    # Handle month rollover
    while month > 12:
        month -= 12
        year += 1
    
    # Handle day rollover
    days_in_month = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    
    while True:
        max_days = days_in_month[month - 1]
        # Adjust for leap years
        if month == 2 and (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)):
            max_days = 29
        
        if day <= max_days:
            break
        
        day -= max_days
        month += 1
        if month > 12:
            month = 1
            year += 1
    
    return year, month, day


def main():
    """Main entry point for the script."""
    if len(sys.argv) != 2:
        print("Usage: python saflok_parser.py <nfc_file>")
        sys.exit(1)
    
    nfc_file = sys.argv[1]
    
    try:
        # Parse the NFC file
        uid, blocks = parse_nfc_file(nfc_file)
        print(f"Reading NFC file: {nfc_file}")
        print(f"UID: {' '.join(f'{b:02X}' for b in uid)}")
        
        # Parse the Saflok data
        result = saflok_parse(uid, blocks)
        
        if result:
            print("\nSaflok Card Data:")
            print("=" * 50)
            print(result)
        else:
            print("Failed to parse Saflok data")
            
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


def parse_nfc_file(filename: str) -> Tuple[bytes, Dict[int, bytes]]:
    """
    Parse a Flipper Zero .nfc file and extract UID and block data.
    
    Args:
        filename: Path to the .nfc file
        
    Returns:
        Tuple of (UID bytes, dict of block_number -> block_data)
    """
    try:
        with open(filename, 'r') as f:
            content = f.read()
    except FileNotFoundError:
        raise ValueError(f"File not found: {filename}")
    except PermissionError:
        raise ValueError(f"Permission denied reading file: {filename}")
    except Exception as e:
        raise ValueError(f"Error reading file {filename}: {e}")
    
    uid = None
    blocks = {}
    
    for line in content.splitlines():
        line = line.strip()
        if line.startswith('UID:'):
            uid_hex = line.split(':', 1)[1].strip().replace(' ', '')
            try:
                uid = bytes.fromhex(uid_hex)
            except ValueError:
                raise ValueError(f"Invalid UID format: {uid_hex}")
        elif line.startswith('Block '):
            parts = line.split(':', 1)
            if len(parts) == 2:
                try:
                    block_num = int(parts[0].split()[1])
                    block_data_hex = parts[1].strip().replace(' ', '')
                    # Skip blocks with ?? (unknown data)
                    if '?' not in block_data_hex:
                        blocks[block_num] = bytes.fromhex(block_data_hex)
                except (ValueError, IndexError):
                    continue  # Skip invalid block lines
    
    if uid is None:
        raise ValueError("Could not find UID in NFC file")
    
    if len(blocks) == 0:
        raise ValueError("No valid blocks found in NFC file")
    
    return uid, blocks


if __name__ == "__main__":
    main()