import os
import subprocess
import glob
import re
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import time
import shlex
import ipaddress

class WebsiteMirror:
    def __init__(self, output_dir="cloned_site", username=None, password=None, login_url=None, token=None, max_pages=1000, max_depth=10, rate_limit=0.5):
        self.output_dir = output_dir
        self.username = username
        self.password = password
        self.login_url = login_url
        self.token = token
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.rate_limit = rate_limit
        self.pages_crawled = 0

    def is_safe_url(self, url):
        """Check if URL is safe to request (not internal network)."""
        try:
            parsed = urlparse(url)
            if not parsed.scheme in ['http', 'https']:
                return False

            # Get hostname/IP
            hostname = parsed.hostname
            if not hostname:
                return False

            # Block localhost
            if hostname.lower() in ['localhost', '127.0.0.1', '::1']:
                return False

            # Try to resolve hostname to IP
            try:
                import socket
                ip_str = socket.gethostbyname(hostname)
                ip = ipaddress.ip_address(ip_str)

                # Block private IP ranges
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                    return False
            except (socket.gaierror, ValueError):
                # If we can't resolve, block it for safety
                return False

            return True
        except Exception:
            return False

    def perform_login(self):
        """Perform form-based login and store session cookies."""
        if not all([self.username, self.password, self.login_url]):
            print("Missing username, password, or login_url for form-based authentication.")
            return False

        # Validate URL is safe
        if not self.is_safe_url(self.login_url):
            print(f"Login URL is not safe (internal network or invalid): {self.login_url}")
            return False

        try:
            # Fetch login page to extract CSRF token (if present)
            response = self.session.get(self.login_url, timeout=10)
            response.raise_for_status()
            soup = BeautifulSoup(response.text, 'html.parser')
            csrf_token = None

            # Look for common CSRF token input fields
            csrf_input = soup.find('input', {'name': re.compile(r'(csrf|token|_token)', re.I)})
            if csrf_input and csrf_input.get('value'):
                csrf_token = csrf_input.get('value')

            # Prepare login payload
            payload = {
                'username': self.username,
                'password': self.password
            }
            if csrf_token:
                payload['_token'] = csrf_token  # Common name for CSRF token

            # Attempt login
            login_response = self.session.post(self.login_url, data=payload, timeout=10)
            login_response.raise_for_status()

            # Check if login was successful (heuristic: no redirect to login page, presence of session cookies)
            if 'login' in login_response.url or len(self.session.cookies) == 0:
                print("Login failed: Incorrect credentials or server error.")
                return False

            print("Login successful. Session cookies stored.")
            return True

        except requests.RequestException as e:
            print(f"Error during login: {e}")
            return False

    def clone(self, url):
        """Clone a website for static analysis, handling authentication if provided."""
        # Validate URL is safe
        if not self.is_safe_url(url):
            print(f"URL is not safe (internal network or invalid): {url}")
            return False

        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir, mode=0o750)

        # Handle authentication
        authenticated = False
        if self.token:
            self.session.headers.update({'Authorization': f'Bearer {self.token}'})
            authenticated = True
            print("Using token-based authentication.")
        elif self.username and self.password and self.login_url:
            if self.perform_login():
                authenticated = True
            else:
                print("Falling back to unauthenticated mirroring.")
                self.session = requests.Session()  # Reset session

        if authenticated:
            return self._clone_authenticated(url)
        else:
            return self._clone_unauthenticated(url)

    def _clone_unauthenticated(self, url):
        """Clone a website using wget for unauthenticated sites."""
        try:
            # Use list form of subprocess.run to avoid shell injection
            # URL is already validated by is_safe_url() before this is called
            subprocess.run([
                "wget",
                "--recursive",
                "--no-clobber",
                "--page-requisites",
                "--html-extension",
                "--convert-links",
                "--restrict-file-names=windows",
                f"--directory-prefix={self.output_dir}",
                "--",  # Prevents URL from being interpreted as option
                url
            ], check=True, capture_output=True, text=True)
            print(f"Successfully cloned {url} to {self.output_dir}")
            return True
        except subprocess.CalledProcessError as e:
            print(f"Error cloning website: {e.stderr}")
            return False
        except FileNotFoundError:
            print("Error: wget not found. Please install wget or use authenticated mode.")
            return False

    def _clone_authenticated(self, url):
        """Clone a website using requests for authenticated sites."""
        visited_urls = set()
        urls_to_visit = {url}
        parsed_base = urlparse(url)
        base_url = f"{parsed_base.scheme}://{parsed_base.netloc}"

        while urls_to_visit and self.pages_crawled < self.max_pages:
            current_url = urls_to_visit.pop()
            if current_url in visited_urls:
                continue

            # Validate each URL before requesting
            if not self.is_safe_url(current_url):
                print(f"Skipping unsafe URL: {current_url}")
                continue

            try:
                response = self.session.get(current_url, timeout=10)
                response.raise_for_status()
                visited_urls.add(current_url)
                self.pages_crawled += 1

                # Save the response content
                self._save_response(current_url, response)

                # Only parse HTML for links
                content_type = response.headers.get('Content-Type', '').lower()
                if 'text/html' in content_type or 'application/xhtml+xml' in content_type:
                    # Parse for additional links
                    soup = BeautifulSoup(response.text, 'html.parser')

                    # Find links in <a> tags (href)
                    for link in soup.find_all('a', href=True):
                        href = link.get('href')
                        abs_url = urljoin(current_url, href)
                        parsed_url = urlparse(abs_url)
                        if parsed_url.netloc == parsed_base.netloc and abs_url not in visited_urls:
                            urls_to_visit.add(abs_url)

                    # Find resources in <script> and <img> tags (src)
                    for resource in soup.find_all(['script', 'img'], src=True):
                        src = resource.get('src')
                        abs_url = urljoin(current_url, src)
                        parsed_url = urlparse(abs_url)
                        if parsed_url.netloc == parsed_base.netloc and abs_url not in visited_urls:
                            urls_to_visit.add(abs_url)

                    # Find resources in <link> tags (href)
                    for resource in soup.find_all('link', href=True):
                        href = resource.get('href')
                        abs_url = urljoin(current_url, href)
                        parsed_url = urlparse(abs_url)
                        if parsed_url.netloc == parsed_base.netloc and abs_url not in visited_urls:
                            urls_to_visit.add(abs_url)

                # Handle API endpoints (JSON responses)
                if response.headers.get('Content-Type', '').startswith('application/json'):
                    try:
                        json_data = response.json()
                        for key, value in self._extract_urls_from_json(json_data, base_url):
                            parsed_value = urlparse(value)
                            if parsed_value.netloc == parsed_base.netloc and value not in visited_urls and self.is_safe_url(value):
                                urls_to_visit.add(value)
                    except ValueError:
                        pass

                # Rate limiting to avoid overwhelming the server
                time.sleep(self.rate_limit)

            except requests.RequestException as e:
                print(f"Error fetching {current_url}: {e}")

        if self.pages_crawled >= self.max_pages:
            print(f"Reached maximum page limit ({self.max_pages})")

        print(f"Successfully cloned {url} to {self.output_dir} with authentication ({self.pages_crawled} pages)")
        return len(visited_urls) > 0

    def _extract_urls_from_json(self, data, base_url):
        """Extract URLs from JSON data."""
        urls = []
        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, str) and (value.startswith('http://') or value.startswith('https://')):
                    urls.append((key, value))
                elif isinstance(value, (dict, list)):
                    urls.extend(self._extract_urls_from_json(value, base_url))
        elif isinstance(data, list):
            for item in data:
                urls.extend(self._extract_urls_from_json(item, base_url))
        return urls

    def _save_response(self, url, response):
        """Save the response content to a file."""
        parsed_url = urlparse(url)
        path = parsed_url.path.lstrip('/')
        if not path:
            path = 'index.html'
        elif not os.path.splitext(path)[1]:
            path = os.path.join(path, 'index.html')

        # Sanitize path to prevent directory traversal
        # Remove any .. components and normalize
        path = os.path.normpath(path)
        path_components = path.split(os.sep)
        safe_components = [c for c in path_components if c and c not in ('.', '..')]
        safe_path = os.path.join(*safe_components) if safe_components else 'index.html'

        file_path = os.path.join(self.output_dir, parsed_url.netloc, safe_path)

        # Ensure the final path is still within output_dir (additional safety check)
        real_output_dir = os.path.realpath(self.output_dir)
        real_file_path = os.path.realpath(file_path)
        if not real_file_path.startswith(real_output_dir):
            print(f"Warning: Prevented path traversal attempt: {url}")
            return

        os.makedirs(os.path.dirname(file_path), exist_ok=True)

        content_type = response.headers.get('Content-Type', '').split(';')[0].strip().lower()

        # Determine if content is binary or text
        binary_types = ['image/', 'application/pdf', 'application/zip', 'application/octet-stream',
                       'video/', 'audio/', 'font/']
        is_binary = any(content_type.startswith(bt) for bt in binary_types)

        # Determine file extension
        if content_type in ('text/html', 'application/xhtml+xml'):
            ext = '.html'
        elif content_type == 'application/javascript' or content_type == 'text/javascript':
            ext = '.js'
        elif content_type == 'text/css':
            ext = '.css'
        elif content_type == 'application/json':
            ext = '.json'
        else:
            ext = os.path.splitext(safe_path)[1] or '.html'

        file_path = os.path.splitext(file_path)[0] + ext

        try:
            if is_binary:
                # Save binary content
                with open(file_path, 'wb') as f:
                    f.write(response.content)
            else:
                # Save text content
                with open(file_path, 'w', encoding='utf-8', errors='ignore') as f:
                    f.write(response.text)

            # Set secure file permissions
            os.chmod(file_path, 0o640)

        except Exception as e:
            print(f"Error saving {file_path}: {e}")

    def get_cloned_files(self):
        """Return a list of all cloned files for analysis."""
        file_types = ('*.html', '*.js', '*.css', '*.php', '*.py', '*.rb', '*.java', '*.cs', '*.go', '*.json')
        files = []
        for file_type in file_types:
            files.extend(glob.glob(os.path.join(self.output_dir, '**', file_type), recursive=True))
        return files
