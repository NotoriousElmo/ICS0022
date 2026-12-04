#!/bin/bash
set -u

BINARY_PATH="$(cd "$(dirname "$0")" && pwd)/secure_files/secure_files"
WORK_DIRECTORY=$(mktemp -d)

# remove the working directory however the script ends, so repeated runs leave nothing in /tmp
trap 'cd / && rm -rf "$WORK_DIRECTORY"' EXIT

cd "$WORK_DIRECTORY"
if [ $? -ne 0 ]; then
    echo "FAIL: Could not enter working directory"
    exit 1
fi

USER_NAME=$(whoami)
failure_count=0

pass_test() {
    local message="$1"
    echo "PASS: ${message}"
}

fail_test() {
    local message="$1"
    echo "FAIL: ${message}"
    failure_count=$((failure_count + 1))
}

skip_test() {
    local message="$1"
    echo "SKIP: ${message}"
}

assert_failure_with_password() {
    local test_description="$1"
    local password_input="$2"
    shift 2

    local raw_output
    raw_output=$(echo -e "$password_input" | "$BINARY_PATH" "$@" 2>&1)
    local exit_code=$?

    local cleaned_output
    cleaned_output=$(echo "$raw_output" | sed 's/Enter password: //g; s/Repeat password: //g' | tr -d '\r\n')

    if [ $exit_code -eq 0 ]; then
        fail_test "${test_description} exited with success but should have failed"
    elif [ "$cleaned_output" != "secure_files: operation failed" ]; then
        fail_test "${test_description} gave wrong terminal output: ${cleaned_output}"
    else
        pass_test "${test_description}"
    fi
}

assert_failure_no_password() {
    local test_description="$1"
    shift 1

    local raw_output
    raw_output=$("$BINARY_PATH" "$@" 2>&1)
    local exit_code=$?

    local cleaned_output
    cleaned_output=$(echo "$raw_output" | sed 's/Enter password: //g; s/Repeat password: //g' | tr -d '\r\n')

    if [ $exit_code -eq 0 ]; then
        fail_test "${test_description} exited with success but should have failed"
    elif [ "$cleaned_output" != "secure_files: operation failed" ]; then
        fail_test "${test_description} gave wrong terminal output: ${cleaned_output}"
    else
        pass_test "${test_description}"
    fi
}

# Password validation tests
assert_failure_with_password "Fails: Initialise with 14 character password" "12345678901234\n12345678901234" init --user "$USER_NAME"

assert_failure_with_password "Fails: Initialise with mismatched passwords" "TestPassword123\nTestPassword124" init --user "$USER_NAME"

echo -e "123456789012345\n123456789012345" | "$BINARY_PATH" init --user "$USER_NAME" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Initialise with 15 character password"
else
    pass_test "Succeeds: Initialise with 15 character password"
fi
rm -rf .secure_files

# the password buffer is 256 bytes: 254 characters + newline + NUL is the longest accepted input
password_254=$(printf "%0254d" 0)
echo -e "${password_254}\n${password_254}" | "$BINARY_PATH" init --user "$USER_NAME" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Initialise with 254 character password"
else
    pass_test "Succeeds: Initialise with 254 character password"
fi
rm -rf .secure_files

password_255=$(printf "%0255d" 0)
assert_failure_with_password "Fails: Initialise with 255 character password" "${password_255}\n${password_255}" init --user "$USER_NAME"
rm -rf .secure_files

# Permanent initialisation for remaining tests
echo -e "TestPassword123\nTestPassword123" | "$BINARY_PATH" init --user "$USER_NAME" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Initialise main profile"
else
    pass_test "Succeeds: Initialise main profile"
fi

# Salted hash: the same password in two new profiles must give two different Argon2id hash strings
mkdir -m 700 "salt_a" "salt_b"
(cd "salt_a" && echo -e "TestPassword123\nTestPassword123" | "$BINARY_PATH" init --user "$USER_NAME" >/dev/null 2>&1)
(cd "salt_b" && echo -e "TestPassword123\nTestPassword123" | "$BINARY_PATH" init --user "$USER_NAME" >/dev/null 2>&1)
hash_a=$(head -c 128 "salt_a/.secure_files/${USER_NAME}.profile" 2>/dev/null | tr -d '\0')
hash_b=$(head -c 128 "salt_b/.secure_files/${USER_NAME}.profile" 2>/dev/null | tr -d '\0')
rm -rf "salt_a" "salt_b"

if [[ "$hash_a" != '$argon2id$'* ]] || [ "$hash_a" = "$hash_b" ]; then
    fail_test "Succeeds: Store a salted Argon2id hash, different for the same password"
else
    pass_test "Succeeds: Store a salted Argon2id hash, different for the same password"
fi

# grep returns 1 only when the profile exists and does not contain the password
grep -q -s -F "TestPassword123" ".secure_files/${USER_NAME}.profile"
if [ $? -ne 1 ]; then
    fail_test "Succeeds: Keep the password out of the profile"
else
    pass_test "Succeeds: Keep the password out of the profile"
fi

# Test a zero-byte file
head -c 0 /dev/urandom > "file_0"
cp "file_0" ".original_0"

echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "file_0" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Encrypt file of size 0"
else
    pass_test "Succeeds: Encrypt file of size 0"
fi

echo "TestPassword123" | "$BINARY_PATH" decrypt --user "$USER_NAME" "file_0.enc" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Decrypt file of size 0"
else
    pass_test "Succeeds: Decrypt file of size 0"
fi

cmp -s "file_0" ".original_0"
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Match decrypted file of size 0"
else
    pass_test "Succeeds: Match decrypted file of size 0"
fi

# Test a 1-byte file
head -c 1 /dev/urandom > "file_1"
cp "file_1" ".original_1"

echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "file_1" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Encrypt file of size 1"
else
    pass_test "Succeeds: Encrypt file of size 1"
fi

echo "TestPassword123" | "$BINARY_PATH" decrypt --user "$USER_NAME" "file_1.enc" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Decrypt file of size 1"
else
    pass_test "Succeeds: Decrypt file of size 1"
fi

cmp -s "file_1" ".original_1"
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Match decrypted file of size 1"
else
    pass_test "Succeeds: Match decrypted file of size 1"
fi

# Test exactly one 64 KiB chunk
head -c 65536 /dev/urandom > "file_65536"
cp "file_65536" ".original_65536"

echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "file_65536" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Encrypt file of size 65536"
else
    pass_test "Succeeds: Encrypt file of size 65536"
fi

echo "TestPassword123" | "$BINARY_PATH" decrypt --user "$USER_NAME" "file_65536.enc" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Decrypt file of size 65536"
else
    pass_test "Succeeds: Decrypt file of size 65536"
fi

cmp -s "file_65536" ".original_65536"
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Match decrypted file of size 65536"
else
    pass_test "Succeeds: Match decrypted file of size 65536"
fi

# Test one chunk plus 1 byte
head -c 65537 /dev/urandom > "file_65537"
cp "file_65537" ".original_65537"

echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "file_65537" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Encrypt file of size 65537"
else
    pass_test "Succeeds: Encrypt file of size 65537"
fi

echo "TestPassword123" | "$BINARY_PATH" decrypt --user "$USER_NAME" "file_65537.enc" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Decrypt file of size 65537"
else
    pass_test "Succeeds: Decrypt file of size 65537"
fi

cmp -s "file_65537" ".original_65537"
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Match decrypted file of size 65537"
else
    pass_test "Succeeds: Match decrypted file of size 65537"
fi

# Set up a victim file for tampering and deletion tests
echo "This is confidential data for tampering tests" > "victim.txt"
cp "victim.txt" ".original_victim"

echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "victim.txt" >/dev/null 2>&1

if [ -f "victim.txt" ]; then
    fail_test "Succeeds: Remove plaintext victim file after encryption"
else
    pass_test "Succeeds: Remove plaintext victim file after encryption"
fi

# grep returns 1 only when the encrypted file exists and does not contain the plaintext
grep -q -s -F "confidential data" "victim.txt.enc"
if [ $? -ne 1 ]; then
    fail_test "Succeeds: Ensure ciphertext differs from plaintext"
else
    pass_test "Succeeds: Ensure ciphertext differs from plaintext"
fi

# Tampering test
cp "victim.txt.enc" "pristine_victim.txt.enc"
cp "pristine_victim.txt.enc" "tampered_victim.txt.enc"
# flip one bit, since writing 0xff left the file unchanged whenever that byte was already 0xff
original_byte=$(od -An -tu1 -j 60 -N 1 "tampered_victim.txt.enc" | tr -d ' ')
printf "\\$(printf '%03o' $((original_byte ^ 1)))" | dd of="tampered_victim.txt.enc" bs=1 seek=60 conv=notrunc 2>/dev/null

assert_failure_with_password "Fails: Decrypt a tampered ciphertext" "TestPassword123" decrypt --user "$USER_NAME" "tampered_victim.txt.enc"

if [ -f "tampered_victim.txt" ]; then
    fail_test "Succeeds: Prevent tampered file creation"
else
    pass_test "Succeeds: Prevent tampered file creation"
fi

# Truncation test: cutting right after the first chunk drops the final chunk, which only the end of stream check notices
# the cut keeps the 44 byte header and one 64 KiB chunk with its 17 byte tag
cp "file_65536.enc" "truncated_65536.enc"
truncate -s $((44 + 65553)) "truncated_65536.enc"

assert_failure_with_password "Fails: Decrypt a truncated ciphertext" "TestPassword123" decrypt --user "$USER_NAME" "truncated_65536.enc"

last_reason=$(tail -n 1 "secure_files.log" | sed 's/.*reason="\(.*\)"$/\1/')
if [ "$last_reason" != "encrypted file is truncated" ]; then
    fail_test "Succeeds: Report the cut as truncation in the log"
else
    pass_test "Succeeds: Report the cut as truncation in the log"
fi

if [ -f "truncated_65536" ]; then
    fail_test "Succeeds: Prevent truncated file creation"
else
    pass_test "Succeeds: Prevent truncated file creation"
fi

# Reordering test: two full chunks swapped
head -c 131072 /dev/urandom > "two_chunks"
echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "two_chunks" >/dev/null 2>&1
{
    head -c 44 "two_chunks.enc"
    tail -c +$((44 + 65553 + 1)) "two_chunks.enc" | head -c 65553
    tail -c +45 "two_chunks.enc" | head -c 65553
    tail -c +$((44 + 2 * 65553 + 1)) "two_chunks.enc"
} > "reordered.enc"

assert_failure_with_password "Fails: Decrypt reordered chunks" "TestPassword123" decrypt --user "$USER_NAME" "reordered.enc"

# Late tampering test: the first chunk is authentic and already written when the second fails, so its plaintext must go
cp "two_chunks.enc" "late_tampered.enc"
original_byte=$(od -An -tu1 -j $((44 + 65553 + 16)) -N 1 "late_tampered.enc" | tr -d ' ')
printf "\\$(printf '%03o' $((original_byte ^ 1)))" | dd of="late_tampered.enc" bs=1 seek=$((44 + 65553 + 16)) conv=notrunc 2>/dev/null

assert_failure_with_password "Fails: Decrypt a tampered second chunk" "TestPassword123" decrypt --user "$USER_NAME" "late_tampered.enc"

if [ -f "late_tampered" ]; then
    fail_test "Succeeds: Remove plaintext written before the bad chunk"
else
    pass_test "Succeeds: Remove plaintext written before the bad chunk"
fi

# Key binding test: B's ciphertext relabelled with A's file ID, and B's key file stored under A's ID, decrypts cleanly
# unless each wrapped key is bound to its own file ID
echo "first" > "key_a.txt"
echo "second" > "key_b.txt"
echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "key_a.txt" >/dev/null 2>&1
echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "key_b.txt" >/dev/null 2>&1
key_file_a=".secure_files/${USER_NAME}.keys/$(od -An -tx1 -j 4 -N 16 "key_a.txt.enc" | tr -d ' \n').key"
key_file_b=".secure_files/${USER_NAME}.keys/$(od -An -tx1 -j 4 -N 16 "key_b.txt.enc" | tr -d ' \n').key"
{
    head -c 4 "key_b.txt.enc"
    tail -c +5 "key_a.txt.enc" | head -c 16
    tail -c +21 "key_b.txt.enc"
} > "relabelled.txt.enc"
cp "$key_file_b" "$key_file_a"

assert_failure_with_password "Fails: Decrypt with a key file bound to another file ID" "TestPassword123" decrypt --user "$USER_NAME" "relabelled.txt.enc"

# Secure deletion (shred) test
key_directory=".secure_files/${USER_NAME}.keys"
key_count_before_shred=$(find "${key_directory}" -type f | wc -l)
cp "pristine_victim.txt.enc" "backup_victim.txt.enc"

echo "TestPassword123" | "$BINARY_PATH" shred --user "$USER_NAME" "pristine_victim.txt.enc" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Execute shred command"
else
    pass_test "Succeeds: Execute shred command"
fi

if [ -f "pristine_victim.txt.enc" ]; then
    fail_test "Succeeds: Remove encrypted file after shredding"
else
    pass_test "Succeeds: Remove encrypted file after shredding"
fi

key_count_after_shred=$(find "${key_directory}" -type f | wc -l)
expected_key_count=$((key_count_before_shred - 1))

if [ "$key_count_after_shred" -ne "$expected_key_count" ]; then
    fail_test "Succeeds: Remove exactly one key file during shred"
else
    pass_test "Succeeds: Remove exactly one key file during shred"
fi

assert_failure_with_password "Fails: Decrypt a file with a shredded key" "TestPassword123" decrypt --user "$USER_NAME" "backup_victim.txt.enc"

# Set up a target for failure tests
echo "target file" > "target.txt"
cp "target.txt" "backup_target.txt"
echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "target.txt" >/dev/null 2>&1

# Authentication failures (target.txt must not exist yet, or decrypt stops before it reads the password)
other_user="nobody"
if [ "$USER_NAME" = "nobody" ]; then
    other_user="root"
fi

assert_failure_with_password "Fails: Decrypt with wrong password" "WrongPassword12" decrypt --user "$USER_NAME" "target.txt.enc"

assert_failure_with_password "Fails: Decrypt with empty password" "" decrypt --user "$USER_NAME" "target.txt.enc"

wrong_password_count=$(grep -c "reason=\"wrong password or corrupted profile\"" "secure_files.log")
if [ "$wrong_password_count" -ne 2 ]; then
    fail_test "Succeeds: Reject both bad passwords at the password check"
else
    pass_test "Succeeds: Reject both bad passwords at the password check"
fi

# a copy of this profile under the other name lets the claim succeed, unless the tool checks the login name
cp ".secure_files/${USER_NAME}.profile" ".secure_files/${other_user}.profile"
cp -r "${key_directory}" ".secure_files/${other_user}.keys"
assert_failure_with_password "Fails: Decrypt as wrong user" "TestPassword123" decrypt --user "$other_user" "target.txt.enc"
rm -rf ".secure_files/${other_user}.profile" ".secure_files/${other_user}.keys"

assert_failure_with_password "Fails: Initialise existing profile" "TestPassword123\nTestPassword123" init --user "$USER_NAME"

# a wrong password must stop encrypt before it writes anything
echo "keep me" > "keep.txt"
cp "keep.txt" "backup_keep.txt"
key_count_before_encrypt=$(find "${key_directory}" -type f | wc -l)
assert_failure_with_password "Fails: Encrypt with wrong password" "WrongPassword12" encrypt --user "$USER_NAME" "keep.txt"

key_count_after_encrypt=$(find "${key_directory}" -type f | wc -l)
if [ -f "keep.txt.enc" ] || ! cmp -s "keep.txt" "backup_keep.txt" || [ "$key_count_after_encrypt" -ne "$key_count_before_encrypt" ]; then
    fail_test "Succeeds: Write nothing after a wrong encrypt password"
else
    pass_test "Succeeds: Write nothing after a wrong encrypt password"
fi

# a wrong password must stop shred before it destroys anything
cp "target.txt.enc" "backup_target.txt.enc"
target_key_file="${key_directory}/$(od -An -tx1 -j 4 -N 16 "target.txt.enc" | tr -d ' \n').key"
assert_failure_with_password "Fails: Shred with wrong password" "WrongPassword12" shred --user "$USER_NAME" "target.txt.enc"

if ! cmp -s "target.txt.enc" "backup_target.txt.enc" || [ ! -f "$target_key_file" ]; then
    fail_test "Succeeds: Keep file and key after a wrong shred password"
else
    pass_test "Succeeds: Keep file and key after a wrong shred password"
fi

cp "backup_target.txt" "target.txt"

# Argument parsing failures
assert_failure_no_password "Fails: Run with no arguments"

assert_failure_with_password "Fails: Run unknown command" "TestPassword123" boguscmd --user "$USER_NAME" "target.txt"

assert_failure_with_password "Fails: Encrypt without user flag" "TestPassword123" encrypt "target.txt"

assert_failure_with_password "Fails: Encrypt with double user flag" "TestPassword123" encrypt --user "$USER_NAME" --user "$USER_NAME" "target.txt"

assert_failure_with_password "Fails: Encrypt with two file paths" "TestPassword123" encrypt --user "$USER_NAME" "target.txt" "other.txt"

assert_failure_with_password "Fails: Initialise with a file path" "TestPassword123" init --user "$USER_NAME" "target.txt"

# Invalid names
assert_failure_with_password "Fails: Encrypt with semicolon in username" "TestPassword123" encrypt --user "bob;id" "target.txt"

# the login name check would reject this name as well, so the log reason shows that the allowlist acted first
last_reason=$(tail -n 1 "secure_files.log" | sed 's/.*reason="\(.*\)"$/\1/')
if [ "$last_reason" != "user name must be 1-32 characters of A-Z a-z 0-9 _ -" ]; then
    fail_test "Succeeds: Reject the semicolon at the username allowlist"
else
    pass_test "Succeeds: Reject the semicolon at the username allowlist"
fi

assert_failure_with_password "Fails: Encrypt with 33 character username" "TestPassword123" encrypt --user "a12345678901234567890123456789012" "target.txt"

# Command injection: the tool never starts a shell, so a file name full of shell syntax must stay a plain name
shell_syntax_name='a;touch INJECTED_1;$(touch INJECTED_2)`touch INJECTED_3`|touch INJECTED_4&'
echo "shell syntax" > "$shell_syntax_name"
cp "$shell_syntax_name" "backup_shell_syntax"
echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "$shell_syntax_name" >/dev/null 2>&1
echo "TestPassword123" | "$BINARY_PATH" decrypt --user "$USER_NAME" "${shell_syntax_name}.enc" >/dev/null 2>&1

if ! cmp -s "$shell_syntax_name" "backup_shell_syntax" || [ -n "$(find . -maxdepth 1 -name 'INJECTED_*')" ]; then
    fail_test "Succeeds: Run no command from a file name with shell syntax"
else
    pass_test "Succeeds: Run no command from a file name with shell syntax"
fi

# Path validation failures
assert_failure_with_password "Fails: Encrypt using parent traversal" "TestPassword123" encrypt --user "$USER_NAME" "../target.txt"

assert_failure_with_password "Fails: Encrypt using absolute path" "TestPassword123" encrypt --user "$USER_NAME" "/etc/hostname"

assert_failure_with_password "Fails: Encrypt with empty path string" "TestPassword123" encrypt --user "$USER_NAME" ""

assert_failure_with_password "Fails: Encrypt missing file" "TestPassword123" encrypt --user "$USER_NAME" "does_not_exist.txt"

mkdir -p "directory_target"
assert_failure_with_password "Fails: Encrypt a directory" "TestPassword123" encrypt --user "$USER_NAME" "directory_target"

ln -s "target.txt" "symlink_target.txt"
assert_failure_with_password "Fails: Encrypt a symbolic link" "TestPassword123" encrypt --user "$USER_NAME" "symlink_target.txt"

long_filename=$(printf "%01100d" 1)
assert_failure_with_password "Fails: Encrypt a file with a path exceeding limits" "TestPassword123" encrypt --user "$USER_NAME" "$long_filename"

assert_failure_with_password "Fails: Decrypt a plaintext file without .enc suffix" "TestPassword123" decrypt --user "$USER_NAME" "target.txt"

# The tool's own files must never be encrypted, because encrypt overwrites and removes the original
profile_path=".secure_files/${USER_NAME}.profile"
cp "$profile_path" ".original_profile"
first_key_file=$(find "${key_directory}" -type f -name '*.key' | head -n 1)
cp "$first_key_file" ".original_key"

assert_failure_with_password "Fails: Encrypt the profile" "TestPassword123" encrypt --user "$USER_NAME" "$profile_path"

assert_failure_with_password "Fails: Encrypt a key file" "TestPassword123" encrypt --user "$USER_NAME" "$first_key_file"

assert_failure_with_password "Fails: Encrypt the log file" "TestPassword123" encrypt --user "$USER_NAME" "secure_files.log"

# the alias name lacks .secure_files, so only the realpath check of the parent folder can catch it
ln -s ".secure_files" "store_alias"
assert_failure_with_password "Fails: Encrypt the profile through a symlinked folder" "TestPassword123" encrypt --user "$USER_NAME" "store_alias/${USER_NAME}.profile"

ln "$profile_path" "profile_hard_link"
assert_failure_with_password "Fails: Encrypt a hard link to the profile" "TestPassword123" encrypt --user "$USER_NAME" "profile_hard_link"
rm "profile_hard_link"

cmp -s "$profile_path" ".original_profile"
if [ $? -ne 0 ] || ! cmp -s "$first_key_file" ".original_key" || [ ! -f "secure_files.log" ]; then
    fail_test "Succeeds: Keep the profile, key file and log intact"
else
    pass_test "Succeeds: Keep the profile, key file and log intact"
fi

# the helpers always run BINARY_PATH, so the copy that encrypts itself is run directly
cp "$BINARY_PATH" "program_copy"
raw_output=$(echo "TestPassword123" | ./program_copy encrypt --user "$USER_NAME" "program_copy" 2>&1)
program_exit_code=$?
cleaned_output=$(echo "$raw_output" | sed 's/Enter password: //g; s/Repeat password: //g' | tr -d '\r\n')

if [ $program_exit_code -eq 0 ] || [ "$cleaned_output" != "secure_files: operation failed" ] || [ -f "program_copy.enc" ] || ! cmp -s "program_copy" "$BINARY_PATH"; then
    fail_test "Fails: Encrypt the running program"
else
    pass_test "Fails: Encrypt the running program"
fi
rm -f "program_copy"

# Locked memory: root can lock memory past the limit, so this only proves something for a normal user
if [ "$(id -u)" -ne 0 ] && command -v prlimit >/dev/null 2>&1; then
    echo "lock test" > "lock_target.txt"
    raw_output=$(echo "TestPassword123" | prlimit --memlock=0:0 "$BINARY_PATH" encrypt --user "$USER_NAME" "lock_target.txt" 2>&1)
    lock_exit_code=$?
    cleaned_output=$(echo "$raw_output" | sed 's/Enter password: //g; s/Repeat password: //g' | tr -d '\r\n')

    if [ $lock_exit_code -eq 0 ] || [ "$cleaned_output" != "secure_files: operation failed" ] || [ ! -f "lock_target.txt" ] || [ -f "lock_target.txt.enc" ]; then
        fail_test "Fails: Encrypt when memory cannot be locked"
    else
        pass_test "Fails: Encrypt when memory cannot be locked"
    fi
else
    skip_test "Fails: Encrypt when memory cannot be locked, which needs a normal user and prlimit"
fi

# Ownership and permission failures
# runs only where sudo works without a password prompt, otherwise the file would not exist and the test would prove nothing
if [ "$(id -u)" -ne 0 ] && sudo -n touch "root_owned.txt" 2>/dev/null; then
    assert_failure_with_password "Fails: Encrypt a file owned by root" "TestPassword123" encrypt --user "$USER_NAME" "root_owned.txt"

    # without the owner check, encrypt fails only later when it cannot delete root's file, and leaves an encrypted copy
    if [ -f "root_owned.txt.enc" ]; then
        fail_test "Succeeds: Create no encrypted copy of the root-owned file"
    else
        pass_test "Succeeds: Create no encrypted copy of the root-owned file"
    fi
    sudo -n rm "root_owned.txt"
else
    skip_test "Root-owned file cases, which need sudo without a password prompt"
fi

echo "read only target" > "readonly.txt"
cp "readonly.txt" "backup_readonly.txt"
chmod 400 "readonly.txt"
original_inode=$(stat -c %i "readonly.txt")
assert_failure_with_password "Fails: Encrypt a read-only file" "TestPassword123" encrypt --user "$USER_NAME" "readonly.txt"

if [ -f "readonly.txt.enc" ]; then
    fail_test "Succeeds: Create no encrypted copy of a read-only file"
else
    pass_test "Succeeds: Create no encrypted copy of a read-only file"
fi

new_inode=$(stat -c %i "readonly.txt" 2>/dev/null || echo "missing")
if [ "$original_inode" != "$new_inode" ] || ! cmp -s "readonly.txt" "backup_readonly.txt"; then
    fail_test "Succeeds: Keep the read-only file unchanged"
else
    pass_test "Succeeds: Keep the read-only file unchanged"
fi

# a working folder that other users can write lets them swap files during a run, so the tool must refuse it
mkdir "open_folder"
chmod 777 "open_folder"
raw_output=$(cd "open_folder" && echo -e "TestPassword123\nTestPassword123" | "$BINARY_PATH" init --user "$USER_NAME" 2>&1)
open_exit_code=$?
cleaned_output=$(echo "$raw_output" | sed 's/Enter password: //g; s/Repeat password: //g' | tr -d '\r\n')

if [ $open_exit_code -eq 0 ] || [ "$cleaned_output" != "secure_files: operation failed" ] || [ -e "open_folder/.secure_files" ]; then
    fail_test "Fails: Run in a folder that other users can write"
else
    pass_test "Fails: Run in a folder that other users can write"
fi

# the key store must stay private to its owner
echo "store test" > "store_target.txt"
chmod 750 ".secure_files"
assert_failure_with_password "Fails: Encrypt with a key store open to the group" "TestPassword123" encrypt --user "$USER_NAME" "store_target.txt"
chmod 700 ".secure_files"

# store folders must be 0700, and the profile, a key file and both outputs 0600
echo "mode test" > "mode.txt"
echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "mode.txt" >/dev/null 2>&1
echo "TestPassword123" | "$BINARY_PATH" decrypt --user "$USER_NAME" "mode.txt.enc" >/dev/null 2>&1
mode_key_file="${key_directory}/$(od -An -tx1 -j 4 -N 16 "mode.txt.enc" | tr -d ' \n').key"
modes=$(stat -c %a ".secure_files" "${key_directory}" "$profile_path" "$mode_key_file" "mode.txt.enc" "mode.txt" 2>/dev/null | tr '\n' ' ')

if [ "$modes" != "700 700 600 600 600 600 " ]; then
    fail_test "Succeeds: Create the store at 0700 and every file at 0600"
else
    pass_test "Succeeds: Create the store at 0700 and every file at 0600"
fi

# Symlink directory escape
outside_directory=$(mktemp -d)
ln -s "$outside_directory" "symlinked_dir"
echo "target" > "${outside_directory}/escape_target.txt"

assert_failure_with_password "Fails: Encrypt a file inside a symlinked directory" "TestPassword123" encrypt --user "$USER_NAME" "symlinked_dir/escape_target.txt"

rm -r -- "$outside_directory"

# Control characters
control_char_name=$(printf "a\x1bb")
echo "target" > "$control_char_name"

assert_failure_with_password "Fails: Encrypt a file with an ESC control character" "TestPassword123" encrypt --user "$USER_NAME" "$control_char_name"

# Valid sub-directory encryption
mkdir -p "valid_sub"
echo "target" > "valid_sub/deep_target.txt"
cp "valid_sub/deep_target.txt" "backup_deep_target.txt"

echo "TestPassword123" | "$BINARY_PATH" encrypt --user "$USER_NAME" "valid_sub/deep_target.txt" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    fail_test "Succeeds: Encrypt file in a valid subdirectory"
else
    pass_test "Succeeds: Encrypt file in a valid subdirectory"
fi

echo "TestPassword123" | "$BINARY_PATH" decrypt --user "$USER_NAME" "valid_sub/deep_target.txt.enc" >/dev/null 2>&1
if [ $? -ne 0 ] || ! cmp -s "valid_sub/deep_target.txt" "backup_deep_target.txt"; then
    fail_test "Succeeds: Decrypt and match file in a valid subdirectory"
else
    pass_test "Succeeds: Decrypt and match file in a valid subdirectory"
fi

# Log file verification
log_permissions=$(stat -c %a "secure_files.log")
if [ "$log_permissions" != "600" ]; then
    fail_test "Succeeds: Enforce 0600 log file permissions"
else
    pass_test "Succeeds: Enforce 0600 log file permissions"
fi

# encryption, decryption and deletion must each leave a success line
encrypt_lines=$(grep -c "event=encrypt outcome=success reason=\"completed\"" "secure_files.log")
decrypt_lines=$(grep -c "event=decrypt outcome=success reason=\"completed\"" "secure_files.log")
shred_lines=$(grep -c "event=shred outcome=success reason=\"completed\"" "secure_files.log")
if [ "$encrypt_lines" -lt 1 ] || [ "$decrypt_lines" -lt 1 ] || [ "$shred_lines" -lt 1 ]; then
    fail_test "Succeeds: Log encrypt, decrypt and shred events"
else
    pass_test "Succeeds: Log encrypt, decrypt and shred events"
fi

# every line must carry the timestamp, level, process, source, user, event, outcome and reason fields
log_line_format='^ts=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z level=(INFO|ERROR|FATAL) pid=[0-9]+ source=local user=[A-Za-z0-9_-]+ event=(init|encrypt|decrypt|shred|unknown|-) outcome=(success|failure) reason="[^"]*"$'
if grep -E -v "$log_line_format" "secure_files.log"; then
    fail_test "Succeeds: Write every log line with all structured fields"
else
    pass_test "Succeeds: Write every log line with all structured fields"
fi

if grep -F -e "TestPassword123" -e "WrongPassword12" -e "12345678901" -e "TestPassword124" "secure_files.log"; then
    fail_test "Succeeds: Keep passwords out of the log file"
else
    pass_test "Succeeds: Keep passwords out of the log file"
fi

if grep -F -e "victim.txt" -e "target.txt" -e "two_chunks" -e "mode.txt" -e "readonly.txt" -e "deep_target" -e "INJECTED" "secure_files.log"; then
    fail_test "Succeeds: Keep file names out of the log file"
else
    pass_test "Succeeds: Keep file names out of the log file"
fi

# Final results
if [ $failure_count -eq 0 ]; then
    echo "ALL TESTS PASSED"
    exit 0
else
    echo "COMPLETED WITH ${failure_count} FAILURES"
    exit 1
fi
