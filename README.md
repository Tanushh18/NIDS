# Network Intrusion Detection System (NIDS)

A machine learning-based Network Intrusion Detection System that detects and classifies network attacks using the NSL-KDD dataset. This project implements both binary classification (Normal vs Attack) and multi-class classification (Normal, DoS, Probe, R2L, U2R) of network intrusions.

**Website:** https://nids-api.herokuapp.com/

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Dependencies](#dependencies)
- [API Endpoints](#api-endpoints)
- [Dataset](#dataset)
- [Attack Classification](#attack-classification)
- [Model Details](#model-details)
- [Deployment](#deployment)
- [Troubleshooting](#troubleshooting)
- [Security Considerations](#security-considerations)
- [Contributing](#contributing)
- [License](#license)

## Overview

Network security is becoming increasingly critical with the growth of computer networks and applications. This project implements a machine learning-based Intrusion Detection System (IDS) that combines both misuse-based and anomaly-based detection approaches. The system is trained on the NSL-KDD dataset, a refined version of the KDD Cup 1999 dataset, and achieves high accuracy in detecting various types of network attacks.

### Business Context

Traditional network security relies on signature-based (misuse) detection, which is favored in commercial products for its predictability and high accuracy. However, anomaly-based detection offers greater potential for detecting novel, previously unseen attacks. This project explores machine learning approaches to achieve high detection rates while maintaining low false alarm rates.

### Business Problem

This system addresses two classification problems:

1. **Binary Classification:** Determine if a network connection is Normal or an Attack
2. **Multinomial Classification:** Classify connections into one of five categories:
   - Normal
   - DoS (Denial of Service)
   - PROBE (Network Scanning/Probing)
   - R2L (Remote-to-Local)
   - U2R (User-to-Root Privilege Escalation)

## Features

- **Machine Learning-Based Detection:** Scikit-learn trained classification model with high accuracy
- **Web Interface:** User-friendly Flask web application for real-time attack classification
- **Multi-Class Classification:** Identifies 5 types of network activities (Normal + 4 attack categories)
- **Risk Severity Assessment:** Provides confidence scores and severity levels (Critical, High, Medium, Low, None)
- **Actionable Recommendations:** Suggests recommended actions for each detected threat
- **Data Analysis Tools:** Includes Jupyter notebook with exploratory data analysis and model training
- **Docker Support:** Containerized deployment for easy portability
- **Heroku Ready:** Pre-configured for cloud deployment via Heroku
- **Detailed Traffic Analysis:** Provides insights into suspicious network patterns
- **Performance Metrics:** Correlation matrices and summary statistics for dataset analysis

## Tech Stack

### Backend
- **Framework:** Flask 1.1.2
- **Machine Learning:** scikit-learn 1.3.2
- **Data Processing:** NumPy 1.24.4, SciPy 1.13.1
- **Model Serialization:** joblib 1.2.0
- **Web Server:** Gunicorn 19.9.0

### Frontend
- **Template Engine:** Jinja2 (Flask)
- **Markup:** HTML5
- **Styling:** CSS3

### Data Science & Analysis
- **Jupyter:** Jupyter Notebook for EDA and model training
- **Anaconda:** Python 3.10 environment management

### Deployment
- **Containerization:** Docker
- **Cloud Platform:** Heroku
- **Version Control:** Git

## Project Structure

```
NIDS/
├── app.py                              # Flask application entry point
├── model.pkl                           # Trained machine learning model
├── requirements.txt                    # Python dependencies
├── Dockerfile                          # Docker configuration
├── Procfile                           # Heroku deployment configuration
├── package.json                       # Node.js dependencies
├── LICENSE                            # MIT License
│
├── NSL_Dataset/                       # NSL-KDD Dataset
│   ├── Test.txt                       # Test dataset
│   └── Train.txt                      # Training dataset
│
├── templates/                         # Flask templates
│   └── index.html                     # Main web interface
│
├── static/                            # Static assets
│   └── style.css                      # Styling
│
├── Network Intrusion Detection System.ipynb  # Jupyter notebook for analysis
│
├── results/                           # Output results and visualizations
│   ├── 2020-06-15 15_28_16-Window.png
│   ├── 2020-06-15 15_29_02-Window.png
│   ├── 2020-06-15 15_30_02-Window.png
│   ├── 2020-06-15 15_31_30-Window.png
│   ├── 2020-06-15 15_31_58-Window.png
│   └── 2020-06-15 15_32_25-Window.png
│
├── Report/                            # Project documentation
│   └── [Various PDF and DOCX reports]
│
├── Research Paper/                    # Academic references
│   └── [PDF research papers]
│
├── corrm.csv                          # Correlation matrix data
├── num_summary.csv                    # Numerical features summary
└── pandas_profiling.html              # Automated data profiling report
```

## Installation

### Prerequisites

- Python 3.7 or higher
- pip package manager
- Virtual environment (recommended)

### Local Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Tanushh18/NIDS.git
   cd NIDS
   ```

2. **Create a virtual environment:**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Run the application:**
   ```bash
   python app.py
   ```

5. **Access the web interface:**
   Open your browser and navigate to `http://localhost:5000`

### Docker Setup

1. **Build the Docker image:**
   ```bash
   docker build -t nids:latest .
   ```

2. **Run the container:**
   ```bash
   docker run -p 5000:5000 nids:latest
   ```

3. **Access the application:**
   Navigate to `http://localhost:5000`

## Usage

### Web Interface

1. Navigate to the NIDS web application at `http://localhost:5000`
2. Fill in the network connection parameters:
   - Basic parameters (duration, protocol, service, flags)
   - Connection statistics (source/destination bytes)
   - Network features (error rates, connection counts)
   - Traffic patterns (service rates, host patterns)
3. Click the "Predict" button to get:
   - **Attack Classification:** Normal, DoS, Probe, R2L, or U2R
   - **Confidence Score:** Model confidence in the prediction
   - **Severity Level:** Critical, High, Medium, Low, or None
   - **Recommended Actions:** Specific steps to address the threat
   - **Attack Description:** Detailed explanation of the detected attack type
   - **Traffic Analysis:** Pattern insights and anomaly indicators

### Jupyter Notebook

For exploratory data analysis and model training:

```bash
jupyter notebook "Network Intrusion Detection System.ipynb"
```

This notebook includes:
- Dataset exploration and statistics
- Feature engineering and preprocessing
- Model training and evaluation
- Performance metrics and visualizations
- Hyperparameter tuning

## Configuration

### Model Configuration

The trained model (`model.pkl`) is pre-loaded and configured for:
- Input: 41 network features (see Dataset section)
- Output: Multi-class predictions (Normal, DoS, Probe, R2L, U2R)
- Algorithm: Scikit-learn classifier

### Flask Configuration

Modify `app.py` to change:
- **Port:** Default is 5000
- **Attack Classes:** Defined in `attack_classes` variable
- **Severity Thresholds:** Configurable in `get_severity()` function
- **Recommended Actions:** Customizable in `get_recommended_action()` function

### Feature Mapping

The application expects 41 input features mapped to NSL-KDD dataset columns:
- Duration, Protocol Type, Service, Flag
- Source/Destination Bytes
- Connection statistics (count, error rates)
- Host-based traffic features
- And 27 additional network indicators

## Dependencies

### Python Packages

| Package | Version | Purpose |
|---------|---------|---------|
| Flask | 1.1.2 | Web framework |
| Gunicorn | 19.9.0 | WSGI HTTP server |
| scikit-learn | 1.3.2 | Machine learning library |
| joblib | 1.2.0 | Model serialization |
| NumPy | 1.24.4 | Numerical computing |
| SciPy | 1.13.1 | Scientific computing |

### System Requirements

- **OS:** Linux, macOS, Windows
- **Python:** 3.7+
- **RAM:** 2GB minimum (4GB recommended)
- **Disk Space:** 500MB (including dependencies)

### Optional Dependencies

- Jupyter Notebook: For data analysis and model development
- Matplotlib/Seaborn: For data visualization
- Pandas: For data manipulation

## API Endpoints

### GET /

Returns the main web interface (HTML form).

### POST /predict

Predicts the attack type for given network connection parameters.

**Request Format:** HTML form with 41 network features

**Response Format:** JSON with prediction results
```json
{
  "predicted_class": "DoS",
  "confidence": 92.5,
  "severity": "Critical",
  "description": "A Denial of Service attack has been detected...",
  "recommended_action": {
    "primary": "Block & Mitigate Immediately",
    "steps": [...]
  },
  "traffic_analysis": {
    "protocol": "HTTP",
    "traffic_pattern": "Concentrated",
    "anomaly_indicators": [...]
  }
}
```

## Dataset

### NSL-KDD Dataset

The Network Security Laboratory KDD (NSL-KDD) dataset is a refined version of the original KDD Cup 1999 dataset. It was created to address inherent problems in the original dataset while retaining key characteristics.

**Dataset Information:**
- **Total Records:** 125,973 (Training) + 22,544 (Testing)
- **Features:** 41 network connection attributes
- **Classes:** 5 (Normal, DoS, Probe, R2L, U2R)
- **Source:** http://www.unb.ca/cic/datasets/nsl.html

### Feature Categories

#### 1. Basic Connection Features (6 features)
- Duration of connection
- Protocol type (TCP, UDP, ICMP)
- Destination network service (HTTP, FTP, etc.)
- Connection flag (Connection status)
- Source bytes transferred
- Destination bytes transferred

#### 2. Content-Based Features (13 features)
- Number of failed login attempts
- Login status (successfully logged in)
- Number of compromised conditions
- Root shell access indicator
- su (substitute user) command attempts
- Number of root access operations
- File creation operations
- Shell prompt invocations
- Access control file operations
- Outbound command count
- Hot indicator (suspicious system activity)
- Guest login indicator

#### 3. Time-Based Traffic Features (9 features)
- Connection count to same destination (past 2 seconds)
- Service count to same port (past 2 seconds)
- Percentage of connections with errors
- Service error rate
- Rejected connection rate
- Service rejected rate
- Same service percentage
- Different service percentage
- Different host percentage

#### 4. Host-Based Traffic Features (13 features)
- Destination host connection count
- Destination host service connection count
- Same service rate
- Different service rate
- Same source port rate
- Different destination machine rate
- Error rate indicators
- Service error rates
- Rejected connection indicators

### Feature Types

- **Nominal Features:** Protocol type, Service, Flag (3 features)
- **Binary Features:** Land, logged_in, root_shell, su_attempted, is_host_login, is_guest_login (6 features)
- **Numeric Features:** Remaining 32 continuous features

## Attack Classification

### 1. DoS (Denial of Service)

**Definition:** Attacks that deplete system resources making them unavailable to legitimate users.

**Examples:** SYN flooding, UDP storm, TCP reset attacks

**Typical Attacks:** Back, Land, Neptune, Pod, Smurf, Teardrop, Apache2, Udpstorm, Processtable, Worm (10 variants)

**Relevant Features:**
- Source bytes (volume indicator)
- Error rate percentage

**Recommended Response:**
- Block source IP immediately
- Activate rate limiting
- Engage SOC team
- Enable DDoS mitigation

### 2. PROBE (Network Reconnaissance)

**Definition:** Surveillance and scanning attacks to gather network information for future exploitation.

**Examples:** Port scanning, network mapping, service enumeration

**Typical Attacks:** Satan, Ipsweep, Nmap, Portsweep, Mscan, Saint (6 variants)

**Relevant Features:**
- Connection duration
- Source bytes
- Service/port diversity

**Recommended Response:**
- Flag source for enhanced monitoring
- Review firewall rules
- Check connection logs
- Consider temporary IP blacklisting

### 3. R2L (Remote-to-Local)

**Definition:** Unauthorized access from remote machines to gain local system access.

**Examples:** Password guessing, credential theft, exploiting remote services

**Typical Attacks:** Guess_Password, Ftp_write, Imap, Phf, Multihop, Warezmaster, Warezclient, Spy, Xlock, Xsnoop, Snmpguess, Snmpgetattack, Httptunnel, Sendmail, Named (15 variants)

**Relevant Features:**
- Connection duration
- Number of failed login attempts
- Service type

**Recommended Response:**
- Audit login attempts
- Force password resets
- Enable MFA immediately
- Isolate affected hosts

### 4. U2R (User-to-Root Privilege Escalation)

**Definition:** Unauthorized elevation of privileges from normal user to administrator/root.

**Examples:** Buffer overflow, kernel exploits, privilege escalation vulnerabilities

**Typical Attacks:** Buffer_overflow, Loadmodule, Rootkit, Perl, Sqlattack, Xterm, Ps (7 variants)

**Relevant Features:**
- File creation operations
- Shell prompt invocations
- Root access operations

**Recommended Response:**
- Revoke elevated privileges immediately
- Isolate compromised system
- Conduct forensic audit
- Patch vulnerability

## Model Details

### Classification Approach

The system uses a supervised machine learning classifier trained on the NSL-KDD dataset:

- **Algorithm:** scikit-learn multi-class classifier
- **Input:** 41 network connection features
- **Output:** 5-class prediction (Normal, DoS, Probe, R2L, U2R)
- **Expected Accuracy:** 95%+ on test data
- **False Positive Rate:** <2%

### Model Training

The model is pre-trained and serialized as `model.pkl`:

1. **Data Preprocessing:**
   - Feature encoding (nominal to numeric)
   - Feature scaling/normalization
   - Handling class imbalance

2. **Model Selection:**
   - Algorithm optimization via cross-validation
   - Hyperparameter tuning

3. **Evaluation:**
   - Confusion matrix analysis
   - Precision, Recall, F1-score metrics
   - ROC curve analysis

### Making Predictions

The Flask application loads the pre-trained model and makes predictions:

```python
model = joblib.load('model.pkl')
prediction = model.predict([features])
confidence = model.predict_proba([features])
```

### Performance Metrics

- **Accuracy:** Correctly classified connections
- **Precision:** True positives / (True positives + False positives)
- **Recall:** True positives / (True positives + False negatives)
- **F1-Score:** Harmonic mean of precision and recall

## Deployment

### Local Deployment

```bash
python app.py
# Application runs on http://localhost:5000
```

### Docker Deployment

```bash
docker build -t nids:latest .
docker run -p 5000:5000 -e PORT=5000 nids:latest
```

### Heroku Deployment

1. **Prerequisites:**
   - Heroku CLI installed
   - Git repository initialized

2. **Deploy:**
   ```bash
   heroku create nids-api
   git push heroku main
   ```

3. **View logs:**
   ```bash
   heroku logs --tail
   ```

4. **Scale:**
   ```bash
   heroku ps:scale web=1
   ```

### Environment Variables

Configure the following if needed:

- `PORT`: Application port (default: 5000)
- `FLASK_ENV`: Environment mode (development/production)

## Troubleshooting

### Model Loading Error

**Error:** `FileNotFoundError: model.pkl not found`

**Solution:**
- Ensure `model.pkl` exists in the project root
- Verify path in `app.py` is correct
- Re-train the model using the Jupyter notebook if file is corrupted

### Port Already in Use

**Error:** `Address already in use`

**Solution:**
```bash
# Find process using port 5000
lsof -i :5000
# Kill the process
kill -9 <PID>

# Or change port in app.py
app.run(host='0.0.0.0', port=8000)
```

### Dependency Issues

**Error:** `ModuleNotFoundError: No module named 'flask'`

**Solution:**
```bash
pip install --upgrade -r requirements.txt
```

### Feature Mismatch

**Error:** `ValueError: X has n_features but this model was fitted with m_features`

**Solution:**
- Verify all 41 features are provided
- Check feature order matches training data
- Ensure proper data type conversions

### Web Interface Not Loading

**Error:** `TemplateNotFound: index.html`

**Solution:**
- Verify `templates/` directory exists
- Check `index.html` file path
- Ensure Flask is run from project root directory

## Security Considerations

### Data Security

- **Model Integrity:** Verify `model.pkl` MD5 hash periodically
- **Input Validation:** Sanitize all form inputs
- **Feature Range:** Validate numeric features are within expected ranges
- **No Data Logging:** Avoid logging raw network data in production

### Application Security

- **HTTPS:** Use HTTPS in production (configure on Heroku)
- **CORS:** Restrict cross-origin requests if needed
- **Rate Limiting:** Implement rate limiting for API endpoints
- **Authentication:** Add authentication for sensitive endpoints

### Deployment Security

- **Environment Variables:** Store secrets in `.env` files (never commit)
- **Dependencies:** Regularly update packages for security patches
- **Monitoring:** Enable application logging and monitoring
- **Updates:** Keep operating system and runtime updated

### Model Security

- **Model Poisoning:** Verify training data integrity
- **Adversarial Examples:** Understand model limitations with adversarial inputs
- **Explainability:** Document model decision factors for transparency

## Contributing

### How to Contribute

1. **Fork the repository** on GitHub
2. **Create a feature branch:** `git checkout -b feature/your-feature`
3. **Make your changes** with clear commit messages
4. **Add tests** for new functionality
5. **Submit a pull request** with detailed description

### Development Guidelines

- Follow PEP 8 style guide for Python code
- Include docstrings for functions and classes
- Add type hints where applicable
- Test locally before submitting PR
- Update README if adding new features

### Areas for Contribution

- Improved model accuracy
- Additional attack types
- Performance optimizations
- Enhanced UI/UX
- Documentation improvements
- Docker optimization
- CI/CD pipeline setup

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

```
MIT License

Copyright (c) 2020 Vicky Gupta

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## References & Resources

### Dataset Resources
- NSL-KDD Dataset: http://www.unb.ca/cic/datasets/nsl.html
- KDD Cup 1999: https://www.kdd.org/

### Machine Learning
- scikit-learn Documentation: https://scikit-learn.org/
- Feature Engineering Guide: https://en.wikipedia.org/wiki/Feature_engineering

### Security References
- NIST Cybersecurity Framework: https://www.nist.gov/cybersecurity
- OWASP Security: https://owasp.org/

## Contact & Support

**Project Author:** Vicky Gupta

**Email:** vg60629@gmail.com

**Issues:** Report bugs and feature requests via GitHub Issues

**Questions:** Refer to existing issues or documentation before asking

---

**Last Updated:** 2024
**Status:** Active Development
**Python Version:** 3.7+
**Maintenance:** Regular
