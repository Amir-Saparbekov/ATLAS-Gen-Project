import requests
import csv
from neo4j import GraphDatabase
from datetime import datetime
import logging
import os

from backend.services.neo4j_config import Neo4jConfigError, get_neo4j_config

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class AbuseFeeder:
    def __init__(self, neo4j_uri, neo4j_user, neo4j_pass):
        self.driver = GraphDatabase.driver(neo4j_uri, auth=(neo4j_user, neo4j_pass))
        self.feeds = {
            'feodo': 'https://feodotracker.abuse.ch/downloads/ipblocklist.csv',
            'ssl': 'https://sslbl.abuse.ch/blacklist/sslblacklist.csv',
            'urlhaus': 'https://urlhaus.abuse.ch/downloads/csv/'
        }

    def close(self):
        self.driver.close()

    def fetch_feed(self, feed_name):
        url = self.feeds.get(feed_name)
        if not url:
            logger.error(f"Unknown feed: {feed_name}")
            return []

        logger.info(f"Fetching {feed_name} from {url}")
        try:
            response = requests.get(url, timeout=30)
            response.raise_for_status()
            
            # Парсим CSV
            content = response.text.splitlines()
            reader = csv.reader(content)
            iocs = []
            for row in reader:
                if row and not row[0].startswith('#'):
                    iocs.append(row)
            logger.info(f"Got {len(iocs)} IOCs from {feed_name}")
            return iocs
        except Exception as e:
            logger.error(f"Error fetching {feed_name}: {e}")
            return []

    def save_ioc_to_neo4j(self, ioc_type, ioc_value, source, first_seen=None):
        with self.driver.session() as session:
            session.run(
                """
                MERGE (i:IOC {type: $type, value: $value})
                SET i.source = $source,
                    i.last_seen = datetime(),
                    i.first_seen = COALESCE(i.first_seen, $first_seen, datetime())
                RETURN i
                """,
                type=ioc_type,
                value=ioc_value,
                source=source,
                first_seen=first_seen
            )

    def process_feed(self, feed_name):
        iocs = self.fetch_feed(feed_name)
        for ioc in iocs:
            # Формат зависит от фида, упрощённо
            if feed_name == 'feodo' and len(ioc) >= 2:
                # Feodo: first_seen, ip
                self.save_ioc_to_neo4j('ip', ioc[0], 'abuse.ch:feodo', ioc[1] if len(ioc) > 1 else None)
            elif feed_name == 'ssl' and len(ioc) >= 2:
                # SSL: first_seen, sha1
                self.save_ioc_to_neo4j('ssl_hash', ioc[0], 'abuse.ch:ssl', ioc[1])
            elif feed_name == 'urlhaus' and len(ioc) >= 4:
                # URLhaus: id, date_added, url, status, ...
                self.save_ioc_to_neo4j('url', ioc[2], 'abuse.ch:urlhaus', ioc[1])
        
        logger.info(f"Processed {len(iocs)} IOCs from {feed_name}")

if __name__ == "__main__":
    try:
        neo4j_config = get_neo4j_config(require_password=True)
    except Neo4jConfigError as exc:
        raise SystemExit(str(exc))

    feeder = AbuseFeeder(neo4j_config.uri, neo4j_config.user, neo4j_config.password)
    try:
        feeder.process_feed('feodo')
        feeder.process_feed('ssl')
        feeder.process_feed('urlhaus')
    finally:
        feeder.close()
