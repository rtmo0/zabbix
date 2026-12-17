#!/bin/bash

DIR="$(dirname "$0")"
CH_SCRIPT=schema
. "$DIR/clickhouse.sh"

ch_query << EOF || exit 1
CREATE TABLE $CH_DB.history_log$CH_LOCAL_SUFFIX$CH_ON_CLUSTER
(
	itemid UInt64,
	clock_ns DateTime64(9),
	value String,
	source String,
	severity Int32,
	logeventid Int32,
	timestamp Int64
)
ENGINE = $CH_ENGINE
PARTITION BY $CH_PARTITION(clock_ns)
PRIMARY KEY (itemid, clock_ns)
TTL clock_ns + toIntervalSecond($CH_TTL)
EOF

ch_create_distributed_table history_log
