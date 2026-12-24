# 🔑 How to Copy and Use API Keys

This guide explains how to copy API keys from the SecureStore UI and use them for API testing.

## 📋 **Copying API Keys from UI**

### **Step 1: Access API Key Management**
1. Open SecureStore web interface: `http://localhost:3000`
2. Login with your credentials (default: `admin` / `admin123`)
3. Click your **user avatar** in the top-right corner
4. Select **"Profile Settings"**
5. Click on the **"API Keys"** tab

### **Step 2: Create a New API Key**
1. Click **"Create API Key"** button
2. Fill in the form:
   - **Name**: Give your key a descriptive name
   - **Description**: Optional description
   - **Scopes**: Select permissions (e.g., `artifact:read`, `artifact:write`)
   - **Rate Limits**: Set hourly/daily limits
   - **Expiration**: Optional expiration date
3. Click **"Create API Key"**

### **Step 3: Copy the API Key**
Once created, you'll see the key in the list:

1. **Locate your key** in the table
2. **Click the eye icon** 👁️ to show the full key
3. **Click the copy icon** 📋 next to the revealed key
4. The key is now **copied to your clipboard**

> ✅ **Success Indicator**: The copy icon changes to a green checkmark when copied successfully.

## 🔑 **API Key Format**
The copied API key will be in this format:
```
key_id:key_secret
```
Example:
```
94d4f22f534f85c5b9500d31c27495f144c7f07dfbbc8f6dfab5eeb73036ad30:de8fd544f7dd926191c16fa9bc9999e30e9156b2724cd3de15e14167b59855a5
```

## 🧪 **Testing Your API Key**

### **Method 1: Using Bash Script**
```bash
# Quick test
./scripts/test_api_key.sh -k "YOUR_COPIED_API_KEY_HERE"

# Specific endpoint test
./scripts/test_api_key.sh -k "YOUR_API_KEY" -t health

# Verbose output
./scripts/test_api_key.sh -k "YOUR_API_KEY" -v --all
```

### **Method 2: Using Python Script**
```bash
# Install requests if needed
pip install requests

# Run all tests
./scripts/test_api_key.py -k "YOUR_COPIED_API_KEY_HERE"

# Specific test
./scripts/test_api_key.py -k "YOUR_API_KEY" -t artifacts

# Against different server
./scripts/test_api_key.py -k "YOUR_API_KEY" -u "https://your-server.com"
```

### **Method 3: Using curl directly**
```bash
# Set your API key
export API_KEY="YOUR_COPIED_API_KEY_HERE"

# Test health endpoint
curl -H "Authorization: Bearer $API_KEY" \
     http://localhost:8080/api/v1/health

# List artifacts
curl -H "Authorization: Bearer $API_KEY" \
     -H "Content-Type: application/json" \
     http://localhost:8080/api/v1/artifacts

# Get dashboard stats
curl -H "Authorization: Bearer $API_KEY" \
     http://localhost:8080/api/v1/stats/dashboard
```

### **Method 4: Using Environment Variable**
```bash
# Set environment variable
export API_KEY="YOUR_COPIED_API_KEY_HERE"

# Run tests without specifying key each time
./scripts/test_api_key.sh --all
./scripts/test_api_key.py --all
```

## 🔗 **Available API Endpoints**

Your API key can access these endpoints (depending on assigned scopes):

### **Public Endpoints** (No auth required)
- `GET /api/v1/health` - Health check

### **Protected Endpoints** (Require API key)
- `GET /api/v1/artifacts` - List artifacts
- `POST /api/v1/artifacts` - Create artifact
- `GET /api/v1/repositories` - List repositories
- `GET /api/v1/scans` - List scans
- `GET /api/v1/stats/dashboard` - Dashboard statistics
- `GET /api/v1/compliance/report` - Compliance reports

### **Admin Endpoints** (Require admin scope)
- `GET /api/keys` - List API keys
- `POST /api/keys` - Create API key
- `DELETE /api/keys/{id}` - Revoke API key

## 📊 **Example API Usage in Code**

### **JavaScript/Node.js**
```javascript
const apiKey = "YOUR_COPIED_API_KEY_HERE";
const baseURL = "http://localhost:8080";

async function testAPI() {
    const response = await fetch(`${baseURL}/api/v1/artifacts`, {
        headers: {
            'Authorization': `Bearer ${apiKey}`,
            'Content-Type': 'application/json'
        }
    });
    
    if (response.ok) {
        const data = await response.json();
        console.log('Artifacts:', data);
    } else {
        console.error('API Error:', response.status);
    }
}

testAPI();
```

### **Python**
```python
import requests

api_key = "YOUR_COPIED_API_KEY_HERE"
base_url = "http://localhost:8080"

headers = {
    'Authorization': f'Bearer {api_key}',
    'Content-Type': 'application/json'
}

response = requests.get(f"{base_url}/api/v1/artifacts", headers=headers)

if response.status_code == 200:
    print("Artifacts:", response.json())
else:
    print(f"API Error: {response.status_code}")
```

### **Go**
```go
package main

import (
    "fmt"
    "net/http"
    "io/ioutil"
)

func main() {
    apiKey := "YOUR_COPIED_API_KEY_HERE"
    url := "http://localhost:8080/api/v1/artifacts"
    
    req, _ := http.NewRequest("GET", url, nil)
    req.Header.Set("Authorization", "Bearer " + apiKey)
    req.Header.Set("Content-Type", "application/json")
    
    client := &http.Client{}
    resp, err := client.Do(req)
    if err != nil {
        fmt.Println("Error:", err)
        return
    }
    defer resp.Body.Close()
    
    body, _ := ioutil.ReadAll(resp.Body)
    fmt.Println("Response:", string(body))
}
```

## 🔒 **Security Best Practices**

### **✅ Do:**
- Copy the API key immediately after creation (it's only shown once)
- Store API keys securely (environment variables, secret management)
- Use specific scopes (principle of least privilege)
- Set appropriate expiration dates
- Monitor API key usage and analytics
- Revoke unused or compromised keys

### **❌ Don't:**
- Commit API keys to version control
- Share API keys in plaintext
- Use overly broad scopes
- Leave keys without expiration in production
- Log API keys in application logs

## 🐛 **Troubleshooting**

### **Issue: Copy shows "undefined"**
- **Fixed**: Updated to use `key_secret` property
- Make sure you're using the latest frontend version

### **Issue: 401 Unauthorized**
- Verify the API key is copied correctly (full key with colon)
- Check if the key has required scopes for the endpoint
- Ensure the key hasn't expired

### **Issue: 403 Forbidden**
- API key is valid but lacks required permissions
- Check the scopes assigned to your key
- Contact admin to grant additional permissions

### **Issue: API key not visible**
- Click the eye icon 👁️ first to reveal the key
- Copy button only appears when key is visible

## 📚 **Additional Resources**

- **Test Scripts**: Use `scripts/test_api_key.sh` or `scripts/test_api_key.py`
- **API Documentation**: See `/docs/` folder for detailed API specs
- **Admin Setup**: See `data/ADMIN_USER_SETUP.md` for user management

---

**Need Help?** Check the application logs or contact your system administrator.