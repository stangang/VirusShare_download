# VirusShare Malware Sample Downloader

A Python script for downloading malware samples from VirusShare.com using their official API with proper rate limiting and safety measures.

## ⚠️ Important Security Warning

**This tool downloads real malware samples!**

- Execute all downloaded files in an isolated environment only
- Use dedicated virtual machines or sandboxes
- Never run samples on production systems
- Follow all applicable laws and regulations
- Use for legitimate security research purposes only

## Features

- **Official API Integration**: Uses VirusShare's official REST API endpoints
- **Rate Limiting**: Automatically enforces 4 downloads per minute limit
- **Hash Validation**: Pre-validates files using `/quick` endpoint before download
- **Automatic Extraction**: Handles password-protected ZIP files (password: `infected`)
- **Progress Tracking**: Real-time progress and statistics
- **Error Handling**: Comprehensive error handling for API failures
- **Multiple Hash Support**: MD5, SHA1, SHA224, SHA256, SHA384, SHA512

## Prerequisites

- Python 3.6+
- VirusShare API key
- Hash list file (`hash.txt`)

## Installation

1. Clone or download this repository
2. Ensure you have the required dependencies:

```bash
# All dependencies are included in Python standard library
# No additional packages required
```

## Configuration

### 1. Get Your API Key

1. Register/login at [VirusShare.com](https://virusshare.com)
2. Navigate to your account page
3. Find your API key in the account settings

### 2. Prepare Hash File

Create a `hash.txt` file in the same directory with one hash per line:

```
d41d8cd98f00b204e9800998ecf8427e
5d41402abc4b2a76b9719d911017c592
7d793037a0760186574b0282f2f435e7
```

Supported hash formats: MD5, SHA1, SHA224, SHA256, SHA384, SHA512

### 3. Update API Key

Edit `main()` function in the script:

```python
API_KEY = "your_actual_api_key_here"  # Replace with your real API key
```

## Usage

Run the script:

```bash
python virusshare_downloader.py
```

The script will:
1. Read hashes from `hash.txt`
2. Validate each hash using VirusShare API
3. Download only confirmed malware samples
4. Auto-extract files from password-protected ZIPs
5. Enforce 4 downloads per minute rate limit
6. Continue until 1000 samples are downloaded or all hashes processed

## Output

- Downloaded samples: `malware_samples/` directory
- File naming: `{hash}_{original_filename}`
- ZIP password: `infected`

## API Endpoints Used

- `/quick` - Quick file status check
- `/download` - File download (returns password-protected ZIP)
- `/file` - Detailed file report
- `/source` - Source information (SHA256 only)

## Rate Limits

- **4 downloads per minute** (strictly enforced)
- Automatic wait time calculation
- Request spacing to avoid API blocks
- Handles HTTP 204 (rate limit) responses

## Monitoring

The script provides real-time statistics:
- Current download progress
- Success rate percentage
- Files per minute speed
- Total running time
- API request count

## Error Handling

- Invalid hashes are skipped
- Non-malware files are skipped
- API errors are handled gracefully
- Network timeouts with retries
- Corrupted downloads are automatically removed

## Estimated Time

- Target: 1000 malware samples
- Rate: 4 samples/minute
- Estimated time: ~4 hours 10 minutes
- Actual time depends on hash quality and success rate

## Legal & Ethical Usage

This tool is intended for:
- Security researchers
- Malware analysts
- Academic research
- Security product testing

**Prohibited uses:**
- Malicious activities
- Distribution of malware
- Unauthorized access
- Any illegal purposes

## Troubleshooting

### Common Issues

1. **API Key Error**: Verify your API key in account settings
2. **Hash File Not Found**: Ensure `hash.txt` exists in script directory
3. **Low Success Rate**: Hash file may contain outdated or invalid hashes
4. **Rate Limiting**: Script automatically handles this - no action needed

### File Structure

```
project/
├── virusshare_downloader.py
├── hash.txt                    # Your hash list
├── malware_samples/            # Download directory (auto-created)
└── README.md
```

## Disclaimer

This tool is provided for educational and research purposes only. Users are solely responsible for complying with all applicable laws and regulations. The authors are not liable for any misuse or damages caused by this software.

## Support

For VirusShare API issues, refer to the official documentation at [VirusShare.com](https://virusshare.com/)

---

**Remember: Safety first! Always handle malware samples in isolated environments.**