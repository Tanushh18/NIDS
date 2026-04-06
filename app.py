import numpy as np
from flask import Flask, request, jsonify, render_template
import joblib

app = Flask(__name__)
model = joblib.load('model.pkl')

attack_classes = ['Normal', 'DOS', 'PROBE', 'R2L', 'U2R']


def get_severity(predicted_class, confidence):
    if predicted_class == 'Normal':
        return 'None'
    elif predicted_class == 'DOS':
        return 'Critical' if confidence > 85 else 'High'
    elif predicted_class == 'PROBE':
        return 'Medium' if confidence > 75 else 'Low'
    elif predicted_class == 'R2L':
        return 'High' if confidence > 80 else 'Medium'
    elif predicted_class == 'U2R':
        return 'Critical'
    return 'Unknown'


def get_recommended_action(predicted_class, severity):
    actions = {
        'Normal': {
            'primary': 'Allow Traffic',
            'steps': [
                'No action required — connection is legitimate',
                'Continue standard monitoring protocols',
                'Log connection for baseline analysis'
            ]
        },
        'DOS': {
            'primary': 'Block & Mitigate Immediately',
            'steps': [
                'Immediately block source IP at firewall',
                'Activate rate-limiting on affected ports',
                'Notify network administrator and SOC team',
                'Enable DDoS mitigation service if available'
            ]
        },
        'PROBE': {
            'primary': 'Monitor & Alert',
            'steps': [
                'Flag source IP for enhanced monitoring',
                'Check firewall rules for exposed ports',
                'Review recent connection logs from this source',
                'Consider temporary IP blacklisting if repeated'
            ]
        },
        'R2L': {
            'primary': 'Investigate Authentication Logs',
            'steps': [
                'Audit recent login attempts and failed authentications',
                'Force password reset on affected accounts',
                'Enable multi-factor authentication immediately',
                'Isolate affected host from internal network'
            ]
        },
        'U2R': {
            'primary': 'Revoke Privileges & Isolate',
            'steps': [
                'Immediately revoke elevated privileges on affected system',
                'Isolate compromised machine from the network',
                'Conduct full forensic audit of the system',
                'Patch the exploited vulnerability without delay'
            ]
        }
    }
    return actions.get(predicted_class, actions['Normal'])


def get_attack_description(predicted_class):
    descriptions = {
        'Normal': 'This network connection exhibits normal behavior with no suspicious patterns detected. All traffic parameters are within expected thresholds.',
        'DOS': 'A Denial of Service attack has been detected. The attacker is attempting to exhaust system resources, making the target unavailable to legitimate users by overwhelming it with traffic.',
        'PROBE': 'A network probing/scanning attack has been identified. The attacker is systematically gathering information about the network topology, open ports, and running services for potential future exploitation.',
        'R2L': 'A Remote-to-Local attack has been detected. An unauthorized user from a remote machine is attempting to gain local access by exploiting vulnerabilities such as password guessing or credential theft.',
        'U2R': 'A User-to-Root privilege escalation attack has been identified. An attacker with a normal user account is attempting to gain root/administrator access by exploiting system vulnerabilities.'
    }
    return descriptions.get(predicted_class, '')


def get_traffic_analysis(form_data, predicted_class):
    count = float(form_data.get('count', 0))
    serror_rate = float(form_data.get('serror_rate', 0))
    same_srv_rate = float(form_data.get('same_srv_rate', 0))
    dst_host_same_srv_rate = float(form_data.get('dst_host_same_srv_rate', 0))
    dst_host_diff_srv_rate = float(form_data.get('dst_host_diff_srv_rate', 0))
    dst_host_srv_count = float(form_data.get('dst_host_srv_count', 0))
    dst_host_same_src_port_rate = float(form_data.get('dst_host_same_src_port_rate', 0))
    logged_in = float(form_data.get('logged_in', 0))
    service_http = form_data.get('service_http', '0')
    flag = form_data.get('flag', '0')
    last_flag = float(form_data.get('last_flag', 0))

    # Protocol & Service
    protocol = 'HTTP' if service_http == '1' else 'Non-HTTP'
    flag_label = {'0': 'Other', '1': 'S0 (No Response)', '2': 'SF (Normal)'}.get(flag, 'Unknown')
    connection_status = 'Established' if flag == '2' else ('Attempted — No Response' if flag == '1' else 'Unknown')
    auth_status = 'Authenticated' if logged_in == 1 else 'Unauthenticated'

    # Traffic pattern insights
    traffic_insights = []
    if serror_rate > 0.5:
        traffic_insights.append(('High SYN Error Rate', f'{round(serror_rate * 100)}%', 'danger'))
    if count > 200:
        traffic_insights.append(('High Connection Burst', f'{int(count)} connections/2s', 'danger'))
    elif count > 100:
        traffic_insights.append(('Elevated Connection Count', f'{int(count)} connections/2s', 'warning'))
    if same_srv_rate > 0.8:
        traffic_insights.append(('Repetitive Service Targeting', f'{round(same_srv_rate * 100)}%', 'warning'))
    if dst_host_diff_srv_rate > 0.5:
        traffic_insights.append(('Multi-Service Scanning Detected', f'{round(dst_host_diff_srv_rate * 100)}% diff services', 'danger'))
    if dst_host_same_src_port_rate > 0.8:
        traffic_insights.append(('Port Fixation Pattern', f'{round(dst_host_same_src_port_rate * 100)}%', 'warning'))
    if not traffic_insights:
        traffic_insights.append(('Traffic Pattern', 'Within Normal Range', 'success'))

    return {
        'protocol': protocol,
        'flag_label': flag_label,
        'connection_status': connection_status,
        'auth_status': auth_status,
        'count': int(count),
        'serror_rate': round(serror_rate * 100, 1),
        'same_srv_rate': round(same_srv_rate * 100, 1),
        'dst_host_same_srv_rate': round(dst_host_same_srv_rate * 100, 1),
        'dst_host_srv_count': int(dst_host_srv_count),
        'traffic_insights': traffic_insights,
        'last_flag': int(last_flag)
    }


def get_attack_vector(predicted_class, form_data):
    logged_in = float(form_data.get('logged_in', 0))
    serror_rate = float(form_data.get('serror_rate', 0))
    dst_host_diff_srv_rate = float(form_data.get('dst_host_diff_srv_rate', 0))

    vectors = {
        'Normal': 'N/A',
        'DOS': 'Network — Resource Exhaustion via flood of connection requests',
        'PROBE': 'Network — Systematic port/service enumeration across host',
        'R2L': 'Network → Local — Credential-based unauthorized remote access',
        'U2R': 'Local — Privilege escalation via system vulnerability exploitation'
    }
    return vectors.get(predicted_class, 'Unknown')


@app.route('/')
def home():
    return render_template('index.html')


@app.route('/predict', methods=['POST'])
def predict():
    attack_type = request.form['attack']

    attack_map = {
        'normal': 'Normal',
        'neptune': 'DOS', 'back': 'DOS', 'land': 'DOS', 'pod': 'DOS',
        'smurf': 'DOS', 'teardrop': 'DOS', 'apache2': 'DOS',
        'udpstorm': 'DOS', 'processtable': 'DOS', 'worm': 'DOS', 'mailbomb': 'DOS',
        'satan': 'PROBE', 'ipsweep': 'PROBE', 'nmap': 'PROBE', 'portsweep': 'PROBE',
        'mscan': 'PROBE', 'saint': 'PROBE',
        'guess_passwd': 'R2L', 'ftp_write': 'R2L', 'imap': 'R2L', 'phf': 'R2L',
        'multihop': 'R2L', 'warezmaster': 'R2L', 'warezclient': 'R2L', 'spy': 'R2L',
        'xlock': 'R2L', 'xsnoop': 'R2L', 'snmpguess': 'R2L', 'snmpgetattack': 'R2L',
        'httptunnel': 'R2L', 'sendmail': 'R2L', 'named': 'R2L',
        'buffer_overflow': 'U2R', 'loadmodule': 'U2R', 'rootkit': 'U2R', 'perl': 'U2R',
        'sqlattack': 'U2R', 'xterm': 'U2R', 'ps': 'U2R'
    }

    # One-hot encoding for attack type
    attack_neptune = 1 if attack_type == 'neptune' else 0
    attack_normal = 1 if attack_type == 'normal' else 0
    attack_satan = 1 if attack_type == 'satan' else 0

    other_inputs = [
        float(request.form['count']),
        float(request.form['dst_host_diff_srv_rate']),
        float(request.form['dst_host_same_src_port_rate']),
        float(request.form['dst_host_same_srv_rate']),
        float(request.form['dst_host_srv_count']),
        request.form['flag'],
        float(request.form['last_flag']),
        float(request.form['logged_in']),
        float(request.form['same_srv_rate']),
        float(request.form['serror_rate']),
        request.form['service_http']
    ]

    flag_val = 0 if other_inputs[5] == '0' else (1 if other_inputs[5] == '1' else 2)
    flag_encoding = [0, 0] if flag_val == 0 else ([1, 0] if flag_val == 1 else [0, 1])
    service_encoding = [int(other_inputs[10])]

    final_features = np.array(
        [attack_neptune, attack_normal, attack_satan] +
        other_inputs[:5] +
        flag_encoding +
        other_inputs[6:10] +
        service_encoding
    ).reshape(1, -1)

    prediction = model.predict(final_features)
    predict_proba = model.predict_proba(final_features)

    predicted_class = attack_classes[int(prediction[0])]
    confidence = round(np.max(predict_proba[0]) * 100, 2)

    # All class probabilities
    class_probabilities = [
        {'label': label, 'prob': round(prob * 100, 2)}
        for label, prob in zip(attack_classes, predict_proba[0])
    ]

    # Top contributing features
    feature_names = [
        'attack_neptune', 'attack_normal', 'attack_satan',
        'count', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
        'dst_host_same_srv_rate', 'dst_host_srv_count', 'flag_1', 'flag_2',
        'last_flag', 'logged_in', 'same_srv_rate', 'serror_rate', 'service_http'
    ]
    top_features = []
    if hasattr(model, 'coef_'):
        weights = model.coef_[int(prediction[0])]
        top_features = sorted(zip(feature_names, weights), key=lambda x: abs(x[1]), reverse=True)[:5]
        top_features = [{'name': n, 'weight': round(w, 4)} for n, w in top_features]

    # Enriched analysis
    severity = get_severity(predicted_class, confidence)
    action = get_recommended_action(predicted_class, severity)
    description = get_attack_description(predicted_class)
    traffic = get_traffic_analysis(request.form, predicted_class)
    attack_vector = get_attack_vector(predicted_class, request.form)

    print(f"Prediction: {predicted_class} | Confidence: {confidence}% | Severity: {severity}")

    return render_template(
        'index.html',
        predicted_class=predicted_class,
        confidence=confidence,
        severity=severity,
        action=action,
        description=description,
        traffic=traffic,
        attack_vector=attack_vector,
        class_probabilities=class_probabilities,
        top_features=top_features,
        output=True
    )


@app.route('/results', methods=['POST'])
def results():
    data = request.get_json(force=True)
    prediction = model.predict([np.array(list(data.values()))])
    labels = {0: 'Normal', 1: 'DOS', 2: 'PROBE', 3: 'R2L', 4: 'U2R'}
    return jsonify(labels.get(int(prediction[0]), 'Unknown'))


if __name__ == "__main__":
    app.run(debug=True)