import urllib.request
import urllib.parse
import json

headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}

print("Testing NVD API 2.0 query without dates...")
url1 = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=100&startIndex=0"
try:
    req = urllib.request.Request(url1, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode('utf-8'))
        print(f"[+] Basic query SUCCESS! Total results: {data.get('totalResults')}")
except Exception as e:
    print(f"[!] Query failed: {e}")

print("\nTesting NVD API 2.0 query with encoded pubStartDate...")
params = {
    'pubStartDate': '2023-01-01T00:00:00.000',
    'pubEndDate': '2023-01-31T23:59:59.999',
    'resultsPerPage': 100
}
url2 = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(params)
print(f"URL: {url2}")
try:
    req = urllib.request.Request(url2, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode('utf-8'))
        print(f"[+] Date query SUCCESS! Total results for Jan 2023: {data.get('totalResults')}")
except Exception as e:
    print(f"[!] Date query failed: {e}")
