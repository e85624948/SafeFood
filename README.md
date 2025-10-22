
SafeFood is a Clarity smart contract that records sensor attestations for food batches and computes compliance status based on temperature and humidity readings. It helps certify food quality across the supply chain using on-chain, append-only data.

## Summary
- Register trusted sensors controlled by principals
- Register food batches with target environmental ranges
- Submit immutable sensor readings for batches
- Compute compliance state from readings: unknown, ok, warning, violation, certified
- Role-based actions for owner, auditors, and sensors
- No cross-contract calls or traits; single contract design

## Roles
- Contract owner: initializes, manages auditors, emergency controls
- Auditors: may certify or revoke a batch based on on-chain readings
- Sensors: submit readings if registered and active

## Data Model
- Sensors: by caller principal, with metadata, location, and active flag
- Batches: identified by uint `batch-id`, with product info and expected ranges
- Readings: appended per batch; each record includes sensor, temp, humidity, timestamp
- Status: computed per batch using risk scoring and threshold logic

## Core Functions (high-level)
- Sensor management: `register-sensor`, `deactivate-sensor`, `update-sensor-meta`
- Batch lifecycle: `create-batch`, `close-batch`
- Readings: `submit-reading`
- Auditing: `certify-batch`, `revoke-certification`
- Views: `get-sensor`, `get-batch`, `get-batch-status`, `get-last-reading`, `get-stats`

## Status Logic
- In-range readings contribute to positive score
- Mild deviations raise warnings
- Severe deviations cause violations
- Auditors can certify once sufficient good readings exist and no violations are present

## Usage
1. Owner registers sensors and auditors
2. Producers create batches with expected ranges
3. Sensors periodically submit readings for batches
4. Anyone can query status; auditors can certify if criteria are met

## Security and Constraints
- Authorization by caller principal; no external calls
- Parameters validated with bounds checks
- Immutable readings history; updates only to metadata and batch lifecycle flags

## Building and Checking
- Create contract: `clarinet contract new safe-food-oracle`
- Place implementation in `contracts/safe-food-oracle.clar`
- Validate: `clarinet check`

## License
MIT