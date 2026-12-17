# Data, safety and ethical boundaries

- **Dataset:** NSL-KDD from the Canadian Institute for Cybersecurity, University of New Brunswick. Source: https://www.unb.ca/cic/datasets/nsl.html. Reproducible mirror used for downloads: https://github.com/defcom17/NSL_KDD.
- **Use:** offline benchmark classification and anomaly-analysis demonstration.
- **Synthetic data:** login scenario and high-frequency traffic variation are explicitly labelled synthetic. No real username, password, IP address or corporate telemetry is collected.
- **No attack generation:** the app never sends packets, scans systems, launches a DoS, creates malware, or performs credential collection.
- **Interpretation:** suspicious and anomalous are model-generated investigation leads. Human review and additional authorized telemetry are required.
- **Redistribution:** keep the dataset citation and attribution with any redistribution and check the upstream terms before public publishing.
