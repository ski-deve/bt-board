#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
비테크놀로지 보안 전광판 - 수집기 + 화면 생성기 (GitHub Actions 용)

실행하면 site/ 폴더에 파일을 만듭니다.
  site/data.json   : 보안뉴스 / 취급 솔루션 영향 취약점 / 신규 고위험 CVE / Cisco 권고 / KISA 보안공지 /
                     국내 보안행사 / 부산·서울 날씨 / 사이버위기 경보 단계 / 통계
  site/index.html  : 1080x1920 세로 전광판 화면 (data.json 을 60초마다 다시 읽음)

패널 구성
  - 상태 바 : KISA 보호나라의 '사이버위기 경보 단계'(관심·주의·경계·심각) + 최근 2일 신규 고위험(CVSS 8.0+) 건수
      경보 단계는 보호나라 '경보단계' 게시판의 최신 공지 제목(예: '관심' → '주의' 상향 조정)에서 현재 단계를 읽습니다.
      읽지 못하면 마지막으로 확인한 단계를 유지하고 '확인 필요'로 표시합니다 (틀린 단계를 단정하지 않음).
  - 오늘의 보안뉴스 : 최신 20건 (4건씩 5페이지)
  - 취급 솔루션 영향 취약점 : 우리가 취급하는 솔루션 자체(Cisco 등)와 관련 SW(nginx, Java, DB, 방화벽·VPN 등)의 취약점
      출처: CISA 악용 목록(KEV, 최근 30일) + NVD 제품 키워드 검색(최근 21일, 7.0 이상) + Cisco PSIRT
  - 신규 고위험 CVE : NVD CVSS 8.0 이상 최신 20건 (위 패널에 해당하는 취급 솔루션·관련 SW 건은 제외)
  - 국내 보안행사 : events.json 직접 등록 + 벡스코 + 기관 게시판 (신청기간·행사일이 지난 항목은 자동 제외)

실행 시간을 줄이기 위한 방식
  - 뉴스·KISA·경보·행사·날씨·NVD 를 동시에 수집합니다.
  - 오래 걸리는 항목(행사 사이트 수집, NVD 제품 키워드 조회, 최근 2일 고위험 건수 집계)은 일정 시간 동안 이전 결과를 재사용합니다.
  - NVD API 키(무료)를 저장소 Secret 'NVD_API_KEY' 로 등록하면 NVD 조회 대기가 크게 줄어듭니다 (선택).

events.json 예시 (저장소 최상위, 없어도 동작)
  [{"date":"2026-12-03","end":"2026-12-03","time":"14:00","title":"행사명","place":"장소",
    "link":"https://...","type":"교육","apply_end":"2026-11-30"}]
  end, time, place, link, type, apply_end(신청 마감일) 은 생략 가능

외부 라이브러리 없이 파이썬 3 표준 라이브러리만 사용합니다.
로컬 테스트:  python fetch_data.py  ->  site 폴더에서  python -m http.server 8080
"""
import concurrent.futures
import email.utils
import html
import http.cookiejar
import json
import os
import re
import ssl
import threading
import time
import datetime as dt
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

# ----------------------------- 설정 -----------------------------
NEWS_FEEDS = [
    ("보안뉴스", "https://www.boannews.com/rss/allArticle.xml"),
    ("데일리시큐", "https://www.dailysecu.com/rss/allArticle.xml"),
]
NEWS_KEEP = 20                # 화면에 보여줄 뉴스 건수 (4건씩 5페이지)
# 제목에 있으면 뉴스에서 제외 (경조사·인사 기사)
EXCLUDE_NEWS = ["화촉", "부고", "부음", "별세", "타계", "빈소", "조문", "결혼", "[인사]", "[동정]"]

CISCO_PSIRT = "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EVENTS_FILE = Path("events.json")

# 날씨 도시 (‹ › 버튼으로 넘김). 이름, 위도, 경도
CITIES = [
    ("부산", 35.1796, 129.0756),
    ("서울", 37.5665, 126.9780),
]

# ----- 사이버위기 경보 단계 (KISA 보호나라) -----
# '경보단계' 게시판 목록. 앞에서부터 시도하고, 공지 제목에서 'A → B' 형태를 찾아 최신 공지의 B 를 현재 단계로 봅니다.
ALERT_BOARDS = [
    "https://www.boho.or.kr/kr/bbs/list.do?bbsId=B0000342&menuNo=205024",
    "https://www.krcert.or.kr/kr/bbs/list.do?bbsId=B0000342&menuNo=205024",
]
ALERT_HOME = "https://www.boho.or.kr/"       # 게시판 수집 실패 시 진단 로그용 (화면 값으로는 쓰지 않음)
ALERT_VIEW = "/kr/bbs/view.do?bbsId=B0000342&menuNo=205024&nttId="

# KISA 보안취약점 정보포털 보안공지 (https://knvd.krcert.or.kr/info/vuln/notice)
KISA_DOMAIN = "https://knvd.krcert.or.kr"
KISA_PAGE = "https://knvd.krcert.or.kr/info/vuln/notice"
KISA_RSS = [
    "https://knvd.krcert.or.kr/rss/security/notice",
    "https://knvd.krcert.or.kr/rss/securityNotice.do",
]
KISA_MAX = 12

# ----- NVD 신규 고위험 CVE -----
NVD_MIN = 8.0                 # 이 점수 이상만 표시 (상태 바 건수도 같은 기준)
NVD_MAX = 20                  # 최신순 최대 건수
NVD_WINDOWS = (6, 24, 48)     # 최근 몇 시간 분량부터 조회할지 (20건이 모이면 멈춤)
HI_INTERVAL = 2 * 3600        # 최근 2일 고위험 건수는 이 간격으로만 새로 집계 (48시간 전체 조회가 무거움)

# ----- 취급 솔루션 영향 취약점 -----
KEV_DAYS = 30                 # CISA 악용 목록: 최근 며칠
PSIRT_DAYS = 30               # Cisco 권고: 최근 며칠
REL_DAYS = 21                 # NVD 제품 키워드 검색: 최근 며칠
REL_MIN = 7.0                 # 연관 SW 는 이 점수 이상만 (솔루션 자체도 동일)
REL_INTERVAL = 2 * 3600       # NVD 제품 키워드 조회 결과 재사용 시간
IMPACT_MAX = 15               # 화면에 보여줄 최대 건수
# NVD 에서 제품명으로 검색할 키워드 (OR 검색이 안 되어 하나씩 조회합니다. 키 없으면 키워드당 약 6.5초)
REL_KEYWORDS = ["genians", "axgate", "netand", "nginx", "openjdk", "apache tomcat", "apache http server",
                "spring framework", "openssh", "mysql server", "postgresql", "microsoft exchange",
                "fortios", "pan-os"]

NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()
NVD_GAP = 0.8 if NVD_API_KEY else 6.5     # NVD 호출 간 최소 간격(초): 키 없으면 30초에 5회 제한

# 자동 넘김 간격(초). 0 이면 끔 (기본: 버튼·드래그로 수동 넘김)
AUTO = {"news": 0, "impact": 0, "nvd": 0, "psirt": 0, "kisa": 0, "events": 0, "wx": 0}

# ----- 국내(부산) 교육·세미나·행사 -----
EVENTS_INTERVAL = 3 * 3600     # 기관 사이트·벡스코 수집 결과 재사용 시간
BOARD_AGE_DAYS = 45            # 신청기간을 알 수 없는 공고는 게시 후 이 일수가 지나면 제외

TARGET_SITES = [    {        "name": "부산정보산업진흥원_ICT교육",        "url": "https://bipa.kr/board/training/list",        "domain": "https://bipa.kr",        "require_param": "seq="    },    {        "name": "부산정보산업진흥원_일반공고",        "url": "https://bipa.kr/board/notice/list",        "domain": "https://bipa.kr",        "require_param": "seq="    },    {        "name": "부산경제진흥원_소상공인디지털",        "url": "https://www.bepa.kr/kor/view.do?no=1502",        "domain": "https://www.bepa.kr",        "require_param": "idx="    },    {        "name": "부산경제진흥원_기업지원사업",        "url": "https://www.bepa.kr/kor/view.do?no=1505",        "domain": "https://www.bepa.kr",        "require_param": "idx="    },    {        "name": "부산과학기술고등교육진흥원_사업",        "url": "https://www.bistep.re.kr/board.es?mid=a10301010000&bid=0002",        "domain": "https://www.bistep.re.kr",        "require_param": "nttSn="    },    {        "name": "부산상공회의소_교육행사",        "url": "https://www.bcci.or.kr/",        "domain": "https://www.bcci.or.kr",        "require_param": "seq="    },    {        "name": "부산지방중소벤처기업청_공고",        "url": "https://www.mss.go.kr/site/busan/ex/bbs/List.do?cbIdx=277",        "domain": "https://www.mss.go.kr",        "require_param": "seq="    }]
BEXCO_URL = "https://www.bexco.co.kr/kor/CMS/EventScheduleMgr/list.do?mCode=MN214"
BEXCO_DOMAIN = "https://www.bexco.co.kr"

# 기술 키워드: 제목에 하나라도 있어야 통과 (영문 약어는 앞뒤에 영문자가 붙지 않은 경우만 일치)
TECH_KW = [
    "AI", "인공지능", "소프트웨어", "SW", "클라우드", "보안", "정보보호",
    "디지털", "전환", "AX", "ICT", "사이버", "데이터", "테크", "코딩",
    "프로그래밍", "오픈스택", "AWS", "아키텍처", "챗봇", "테스팅", "에이지테크"
]
# 보안 관련 공고는 목록 앞쪽에 먼저 보여주고 "보안" 태그를 붙입니다 (소문자로 비교)
SEC_KW = ["보안", "정보보호", "사이버", "해킹", "개인정보", "랜섬", "침해", "암호", "isms", "제로트러스트",
          "ciso", "시큐리티", "security", "cyber", "정보통신망", "취약점"]
# 제목 또는 링크에 있으면 제외
EXCLUDE_KW = [
    "마감", "종료", "완료", "결과", "state=end",
    "임차", "임대", "점포", "상가", "입주", "창업",
    "무역사절단", "사절단", "수출", "환급", "온누리", "전통시장", "자금지원", "안전경영", "해양산업",
    "웨딩", "결혼", "음식", "요리", "식품", "채용", "일자리", "취업", "면접",
    "캠핑", "펫", "반려동물", "뷰티", "패션", "미술", "공연", "축제", "관광", "여행", "국악",
    "입찰", "계약", "낙찰", "용역", "합격", "성료", "마쳐", "마치", "성황", "폐막", "수료"
]
EVENT_TYPES = [
    ("웨비나", ["웨비나", "온라인 강연"]),
    ("컨퍼런스", ["컨퍼런스", "콘퍼런스"]),
    ("교육", ["교육", "강좌", "아카데미", "실습", "훈련", "과정", "양성", "특강", "캠프"]),
    ("세미나", ["세미나", "포럼", "설명회", "워크숍", "강연"]),
]
# 공고 본문에서 신청(접수) 기간 / 행사 일정을 찾을 때 쓰는 말
APPLY_KEYS = ("접수기간", "신청기간", "모집기간", "접수 기간", "신청 기간", "모집 기간", "접수일정", "신청일정",
              "참가신청", "접수마감", "신청마감", "모집마감")
EVENT_KEYS = ("교육기간", "교육 기간", "교육일정", "교육 일정", "교육일시", "행사일시", "행사기간", "개최일시",
              "운영기간", "일시")
STOP_RE = re.compile(r"장소|대상|문의|비용|내용|방법|인원|정원|교육기간|교육일정|교육일시|행사일시|접수기간|신청기간|모집기간")

OUT = Path("site")
UA = {"User-Agent": "Mozilla/5.0 (BeeBoard/1.0)"}
KST = dt.timezone(dt.timedelta(hours=9))

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
    "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.9,en;q=0.9",
}

# SSL 인증서 검증 해제 + 오래된 서버 접속 허용
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE
try:
    _CTX.set_ciphers("DEFAULT@SECLEVEL=1")
except Exception:
    pass
try:
    _CTX.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
except Exception:
    pass

_KEV_CACHE = None
_KEV_LOCK = threading.Lock()
_NVD_LAST = 0.0


# ----------------------------- 유틸 -----------------------------
def http_get(url, timeout=25):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def decode_html(raw, ctype=""):
    """서버가 알려준 인코딩 → meta 태그 → utf-8 → euc-kr → cp949 순서로 시도"""
    cands = []
    m = re.search(r"charset=([\w\-]+)", ctype or "", re.I)
    if m:
        cands.append(m.group(1))
    m = re.search(rb"charset=[\"']?([\w\-]+)", raw[:3000], re.I)
    if m:
        cands.append(m.group(1).decode("ascii", "ignore"))
    cands += ["utf-8", "euc-kr", "cp949"]
    for enc in cands:
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", "ignore")


def fetch_html(url, domain, timeout=10, tries=1):
    """먼저 사이트 대문을 방문해 쿠키를 받고, Referer 를 붙여 목록을 요청"""
    h = dict(BROWSER_HEADERS)
    h["Referer"] = domain + "/"
    last = None
    for i in range(tries):
        try:
            jar = http.cookiejar.CookieJar()
            op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar),
                                             urllib.request.HTTPSHandler(context=_CTX))
            try:
                op.open(urllib.request.Request(domain, headers=h), timeout=6).read(2048)
            except Exception:
                pass
            with op.open(urllib.request.Request(url, headers=h), timeout=timeout) as r:
                raw = r.read()
                ctype = r.headers.get("Content-Type", "")
            return decode_html(raw, ctype)
        except Exception as e:
            last = e
            if i + 1 < tries:
                time.sleep(1.5)
    raise last


def host_of(url):
    p = urllib.parse.urlparse(url)
    return p.scheme + "://" + p.netloc


def to_epoch(s):
    if not s:
        return 0
    s = s.strip()
    try:
        return int(email.utils.parsedate_to_datetime(s).timestamp())
    except Exception:
        pass
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=KST)
        return int(d.timestamp())
    except Exception:
        return 0


def clean(s):
    s = html.unescape(s or "")
    s = re.sub(r"<[^>]+>", "", s)
    return re.sub(r"\s+", " ", s).strip()


def rss_items(root, source):
    out = []
    for it in root.iter("item"):
        title = clean(it.findtext("title"))
        if not title:
            continue
        pub = it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date")
        out.append({
            "src": source,
            "title": title,
            "link": (it.findtext("link") or "").strip(),
            "ts": to_epoch(pub),
            "desc": clean(it.findtext("description") or it.findtext("{http://www.w3.org/2005/Atom}summary") or "")[:400],
        })
    return out


def parse_rss(url, source):
    return rss_items(ET.fromstring(http_get(url)), source)


def parse_rss_text(text, source):
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("\ufeff"))
    return rss_items(ET.fromstring(text), source)


# ----------------------------- 취약점 한글 분류 -----------------------------
# 공격 유형: (영어 키워드들, 한글 이름, 한 줄 영향 설명, 위험 등급 1=빨강 2=주황 3=노랑)
# 위에서부터 먼저 일치하는 것이 적용되므로 순서를 바꾸지 마세요.
ATTACKS = [
    (("remote code execution", "arbitrary code", "code execution", "command injection", "os command",
      "code injection", "deserialization"), "원격 코드 실행", "서버를 원격으로 장악", 1),
    (("authentication bypass", "improper authentication", "missing authentication", "authorization bypass",
      "default credential", "hard-coded", "hardcoded", "auth bypass"), "인증 우회", "로그인 없이 접근", 1),
    (("privilege escalation", "elevation of privilege", "improper privilege", "privilege"),
     "권한 상승", "관리자 권한 탈취", 1),
    (("sql injection",), "SQL 인젝션", "DB 정보 탈취·변조", 1),
    (("xml external entity", "xxe", "server-side request forgery", "ssrf"), "XXE·SSRF", "내부 정보 유출", 2),
    (("path traversal", "directory traversal", "file upload", "arbitrary file", "file read", "file inclusion"),
     "파일 조작·탈취", "서버 파일 열람·유출", 2),
    (("security feature bypass", "bypass"), "보안 기능 우회", "방어 장치 무력화", 2),
    (("buffer overflow", "use after free", "use-after-free", "out-of-bounds", "memory corruption", "heap",
      "type confusion"), "메모리 손상", "코드 실행·장애 유발", 2),
    (("denial of service", "denial-of-service", "resource exhaustion", "crash"),
     "서비스 거부(DoS)", "장비 중단·마비", 3),
    (("cross-site scripting", "xss"), "XSS", "악성 스크립트 실행", 3),
    (("information disclosure", "sensitive information", "information exposure", "information leak", "disclosure"),
     "정보 노출", "민감정보 유출", 3),
]
DEFAULT_ATK = ("기타 취약점", "상세 내용은 원문 확인", 3)

DEFAULT_CAT = "기타 SW·장비"
CATS = [
    (("vpn", "firewall", "adaptive security appliance", "asa", "ftd", "firepower", "fortios", "fortigate",
      "pan-os", "sonicwall", "globalprotect", "netscaler", "big-ip", "secure client"), "방화벽·VPN"),
    (("exchange", "mail", "webmail", "zimbra", "roundcube", "postfix", "esa"), "메일 서버"),
    (("chrome", "chromium", "firefox", "edge", "safari", "browser", "webkit"), "웹 브라우저"),
    (("windows", "kernel", "linux", "ubuntu", "android", "ios", "macos", "apple"), "OS·커널"),
    (("wordpress", "php", "apache", "nginx", "tomcat", "iis", "node.js", "openssh", "ssh", "web", "joomla",
      "drupal", "struts", "spring", "java", "openjdk"), "웹·서버 SW"),
    (("sql", "oracle", "mysql", "postgres", "postgresql", "database", "mongodb", "redis"), "데이터베이스"),
    (("router", "switch", "meraki", "access point", "wlc", "camera", "nas", "synology", "qnap", "d-link",
      "dlink", "tp-link", "zyxel"), "네트워크·IoT 장비"),
    (("vmware", "esxi", "vcenter", "hyper-v", "citrix", "kubernetes", "docker", "gitlab", "jenkins", "ibm",
      "sap", "gpustack", "aspera"), "서버·플랫폼"),
]
SEV_KO = {"Critical": "치명", "High": "높음", "Medium": "중간", "Low": "낮음"}

# ----- 취급 솔루션 매칭 -----
# 솔루션 자체: (표시 이름, 영문 설명에서 찾을 정규식, 연결 솔루션 문구)
OWN = [
    ("Cisco", r"\bcisco\b", "Cisco 보안 패치"),
    ("지니언스", r"genians|지니언스", "지니언스 EDR·NAC"),
    ("AXGATE", r"axgate|악스게이트", "AXGATE 방화벽·VPN"),
    ("SSR", r"metieye|solidstep", "SSR MetiEye·SolidStep"),
    ("넷앤드", r"netand|넷앤드", "넷앤드 PSM·PAM"),
    ("Ai-Spera", r"ai-?spera|아이스페라", "Ai-Spera CTI·ASM"),
]
# 관련 SW·개발 서비스: 영향받는 고객 환경을 점검할 때 연결할 솔루션
RELATED = [
    ("nginx", r"(?<![\w-])nginx(?![\w-])", "SolidStep·MetiEye"),
    ("Java", r"openjdk|(?<![\w.-])jdk(?![\w.-])|oracle java|java se|graalvm|(?<![\w.-])java(?![\w.-])",
     "SolidStep·MetiEye"),
    ("Apache", r"apache tomcat|apache http server|apache httpd|(?<![\w-])httpd(?![\w-])|log4j|apache struts|"
              r"(?<![\w-])struts(?![\w-])", "SolidStep·MetiEye"),
    ("Spring", r"spring (?:framework|boot|cloud|security)", "SolidStep·MetiEye"),
    ("PHP", r"(?<![\w-])php(?![\w-]) (?:versions?|before|prior|8\.|7\.)|php-cgi|php-fpm", "SolidStep·MetiEye"),
    ("IIS", r"microsoft iis|internet information services", "SolidStep·MetiEye"),
    ("DB", r"mysql server|mysql database|postgresql (?:server|before|prior|\d)|microsoft sql server|"
          r"oracle database|mariadb server|(?<![\w-])mssql(?![\w-])", "넷앤드 DB접근통제"),
    ("OpenSSH", r"(?<![\w-])openssh(?![\w-])", "넷앤드 PSM"),
    ("원격접속", r"remote desktop services|remote desktop protocol|(?<![\w-])rdp(?![\w-])|teamviewer|anydesk",
     "넷앤드 PSM"),
    # 타사 방화벽·VPN: 우리 제품(AXGATE·FirePower)은 영향 없음. 해당 장비 고객에게 전환·보완을 제안할 대상
    ("FortiGate", r"fortios|fortigate|fortiproxy|fortiweb|fortimanager|fortianalyzer|fortinet",
     "AXGATE·FirePower 전환 제안"),
    ("Palo Alto", r"pan-os|globalprotect|palo alto", "AXGATE·FirePower 전환 제안"),
    ("Ivanti", r"ivanti connect|pulse secure", "AXGATE·FirePower 전환 제안"),
    ("SonicWall", r"sonicwall", "AXGATE·FirePower 전환 제안"),
    ("Citrix", r"netscaler|citrix gateway", "AXGATE·FirePower 전환 제안"),
    ("F5 BIG-IP", r"big-ip", "AXGATE·FirePower 전환 제안"),
    ("Check Point", r"check point", "AXGATE·FirePower 전환 제안"),
    ("Sophos", r"sophos firewall", "AXGATE·FirePower 전환 제안"),
    ("WatchGuard", r"watchguard", "AXGATE·FirePower 전환 제안"),
    ("Juniper", r"juniper", "AXGATE·FirePower 전환 제안"),
    ("Barracuda", r"barracuda", "AXGATE·FirePower 전환 제안"),
    ("메일", r"microsoft exchange|(?<![\w-])zimbra(?![\w-])|roundcube|(?<![\w-])exim(?![\w-])|postfix",
     "Cisco ESA"),
]


def classify(*texts):
    """제목/설명에서 공격 유형을 찾아 (한글 이름, 영향 설명, 등급) 반환"""
    for t in texts:
        low = (t or "").lower()
        for keys, label, eff, lvl in ATTACKS:
            if any(k in low for k in keys):
                return label, eff, lvl
    return DEFAULT_ATK


def categorize(text):
    low = (text or "").lower()
    for keys, cat in CATS:
        if any(re.search(r"\b" + re.escape(k) + r"\b", low) for k in keys):
            return cat
    return DEFAULT_CAT


def match_product(text):
    """취급 솔루션 자체('솔루션') / 관련 SW('연관SW') 해당 여부. 아니면 ('', '', '')"""
    low = (text or "").lower()
    for label, pat, sol in OWN:
        if re.search(pat, low):
            return "솔루션", label, sol
    for label, pat, sol in RELATED:
        if re.search(pat, low):
            return "연관SW", label, sol
    return "", "", ""


def guess_product(desc):
    """NVD 영문 설명에서 제품명 부분만 대략 추출"""
    try:
        m = re.search(r"(?:vulnerability|flaw|issue|weakness) in (?:the )?(.{4,60}?)"
                      r"(?: (?:of|could|allows|that|which|before|prior|through|version)\b|[,.;(])", desc, re.I)
        if m:
            return m.group(1).strip()
        m = re.match(r"(.{4,40}?)(?: (?:before|prior to|through|version|allows|is|in|up to)\b|[,(])", desc)
        return (m.group(1) if m else desc[:40]).strip()
    except Exception:
        return desc[:40]


def psirt_item(x):
    desc = x.get("desc", "")
    atk, eff, lvl = classify(x["title"], desc)
    cat = categorize(x["title"])
    if cat == DEFAULT_CAT:
        cat = "Cisco 장비·SW"
    m = re.search(r"(?:Impact Rating|Severity)\W{0,6}(Critical|High|Medium|Low)", desc, re.I)
    sev = SEV_KO.get(m.group(1).capitalize(), "") if m else ""
    title = re.sub(r"\s+Vulnerabilit(?:y|ies)$", "", x["title"])
    return {"title": title, "link": x.get("link", ""), "ts": x["ts"],
            "atk": atk, "eff": eff, "lvl": lvl, "cat": cat, "sev": sev}


# ----------------------------- 수집: 뉴스 / Cisco / KEV -----------------------------
def fetch_news():
    items, ok = [], 0
    for name, url in NEWS_FEEDS:
        try:
            items += parse_rss(url, name)
            ok += 1
        except Exception as e:
            print("[실패] 뉴스", name, e)
    if ok == 0:
        raise RuntimeError("모든 뉴스 피드 실패")
    seen, uniq = set(), []
    for it in sorted(items, key=lambda x: x["ts"], reverse=True):
        if any(k in it["title"] for k in EXCLUDE_NEWS):      # 경조사·인사 기사 제외
            continue
        key = re.sub(r"\W", "", it["title"])[:30]
        if key in seen:
            continue
        seen.add(key)
        it.pop("desc", None)
        uniq.append(it)
    return uniq[:NEWS_KEEP]


def fetch_psirt():
    items = parse_rss(CISCO_PSIRT, "Cisco")
    items.sort(key=lambda x: x["ts"], reverse=True)
    return [psirt_item(x) for x in items[:6]]


def load_kev():
    global _KEV_CACHE
    with _KEV_LOCK:
        if _KEV_CACHE is None:
            _KEV_CACHE = json.loads(http_get(KEV_URL, 40).decode("utf-8"))
    return _KEV_CACHE


# ----------------------------- 수집: 사이버위기 경보 단계 (KISA 보호나라) -----------------------------
A_RE = re.compile(r"<a\b([^>]*)>(.*?)</a>", re.S | re.I)
HREF_RE = re.compile(r"href\s*=\s*[\"']([^\"']+)[\"']", re.I)
DATE_RE = re.compile(r"(20\d\d)[.\-/]\s?(\d{1,2})[.\-/]\s?(\d{1,2})")

_LV = "(관심|주의|경계|심각)"
# 예: 사이버위기 경보 단계 '관심' → '주의' 상향 조정
ALERT_RE = re.compile(r"[‘’'\"“”`]?\s*" + _LV + r"\s*[‘’'\"“”`]?\s*(?:→|->|⇒|에서)\s*[‘’'\"“”`]?\s*" + _LV)


def parse_alert_board(page, base_url):
    """경보단계 게시판 목록에서 'A → B' 형태의 공지를 모두 찾음"""
    cands = []
    for m in A_RE.finditer(page):
        title = clean(m.group(2))
        if "경보" not in title:
            continue
        am = ALERT_RE.search(title)
        if not am:
            continue
        hm = HREF_RE.search(m.group(1))
        href = html.unescape(hm.group(1)).strip() if hm else ""
        link = base_url
        if href and not href.lower().startswith(("javascript", "#")):
            link = urllib.parse.urljoin(base_url, href)
        elif href.lower().startswith("javascript"):
            idm = re.search(r"(\d{4,7})", href)
            if idm:
                link = host_of(base_url) + ALERT_VIEW + idm.group(1)
        date = ""
        dm = DATE_RE.search(page[m.end(): m.end() + 400])
        if dm:
            date = "%s-%02d-%02d" % (dm.group(1), int(dm.group(2)), int(dm.group(3)))
        cands.append({"i": len(cands), "from": am.group(1), "level": am.group(2), "title": title,
                      "date": date, "link": link})
    return cands


def fetch_alert(prev):
    """현재 사이버위기 경보 단계. 못 읽으면 마지막으로 확인한 값을 유지(ok=False)하고, 없으면 단계를 비워 둠"""
    old = prev.get("alert") or {}
    for url in ALERT_BOARDS:
        try:
            page = fetch_html(url, host_of(url), 12, 2)
            cands = parse_alert_board(page, url)
            print("[진단] 경보단계", url, "/ 페이지", len(page), "자 / 경보 공지 후보", len(cands), "건")
            for c in cands[:3]:
                print("    -", c["date"] or "(날짜 없음)", c["title"])
            if not cands:
                continue
            dated = [c for c in cands if c["date"]]
            best = max(dated, key=lambda c: (c["date"], -c["i"])) if dated else cands[0]
            print("[성공] 경보단계:", best["level"], "(" + best["date"] + " 공지:", best["title"] + ")")
            return {"level": best["level"], "from": best["from"], "title": best["title"], "date": best["date"],
                    "link": best["link"], "checked": int(time.time()), "ok": True}
        except Exception as e:
            print("[실패] 경보단계", url, e)
    # 게시판에서 못 읽은 경우: 메인 화면 구조를 진단용으로만 기록 (화면 값으로는 쓰지 않음)
    try:
        home = clean(fetch_html(ALERT_HOME, host_of(ALERT_HOME), 10, 1))
        i = home.find("경보")
        print("[진단] 보호나라 메인", len(home), "자 / '경보' 포함:", i >= 0,
              ("/ 주변: " + home[max(0, i - 20): i + 80]) if i >= 0 else "")
    except Exception as e:
        print("[진단] 보호나라 메인 접속 실패", e)
    out = dict(old)
    out["ok"] = False
    return out


# ----------------------------- 수집: NVD (신규 고위험 + 제품 키워드) -----------------------------
def nvd_get(params, timeout=60):
    """NVD 호출. 호출 간 최소 간격(NVD_GAP)을 지키고 한 번 재시도"""
    global _NVD_LAST
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(params)
    headers = dict(UA)
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
    last = None
    for _ in range(2):
        wait = _NVD_LAST + NVD_GAP - time.time()
        if wait > 0:
            time.sleep(wait)
        _NVD_LAST = time.time()
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except Exception as e:
            last = e
            print("[재시도] NVD", e)
            time.sleep(4)
    raise last


def nvd_ts(s):
    try:
        return int(dt.datetime.fromisoformat(str(s)[:19]).replace(tzinfo=dt.timezone.utc).timestamp())
    except Exception:
        return 0


def best_score(metrics):
    """CVSS v4.0 / v3.1 / v3.0 점수 중 가장 높은 값 (제조사·NVD 평가 모두 포함)"""
    best = 0
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in (metrics or {}).get(k, []) or []:
            try:
                sc = float(m.get("cvssData", {}).get("baseScore", 0))
            except Exception:
                sc = 0
            if sc > best:
                best = sc
    return best


def parse_nvd(data):
    out = []
    for v in data.get("vulnerabilities", []):
        c = v.get("cve", {})
        if c.get("vulnStatus") == "Rejected":
            continue
        desc = clean(next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), ""))
        if desc.upper().startswith("** REJECT"):
            continue
        atk, eff, lvl = classify(desc)
        tag, label, sol = match_product(desc)
        out.append({"cve": c.get("id", ""), "score": best_score(c.get("metrics", {})), "desc": desc[:110],
                    "ts": nvd_ts(c.get("published", "")), "atk": atk, "eff": eff, "lvl": lvl,
                    "cat": categorize(desc), "prod": guess_product(desc),
                    "tag": tag, "label": label, "sol": sol})
    return out


def nvd_window(hours, per_page=2000):
    now = dt.datetime.now(dt.timezone.utc)
    start = now - dt.timedelta(hours=hours)
    return {"pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": per_page}


def nvd_pull(hours, max_pages=4):
    """최근 hours 시간 공개분 전체를 페이지를 넘겨 가며 받음 (한 번에 최대 2000건이라 건수 집계가 잘리지 않게)"""
    base = nvd_window(hours)          # 조회 구간은 한 번만 정해서 모든 페이지에 동일하게 사용
    pool, idx, total = [], 0, 0
    for _ in range(max_pages):
        p = dict(base)
        p["startIndex"] = idx
        data = nvd_get(p, 150)
        pool += parse_nvd(data)
        total = int(data.get("totalResults", 0) or 0)
        idx += int(data.get("resultsPerPage", 2000) or 2000)
        if idx >= total:
            break
    return pool, total


def pick_new(pool):
    """신규 고위험 CVE: 점수 기준 이상, 취급 솔루션·관련 SW 건은 제외(영향 패널에서 보여줌), 최신순"""
    good = [x for x in pool if x["score"] >= NVD_MIN and not x["tag"]]
    good.sort(key=lambda x: (x["ts"], x["score"]), reverse=True)
    return good[:NVD_MAX]


def fetch_nvd_list(prev):
    pst = prev.get("stats") or {}
    hi2 = int(pst.get("hi2", 0) or 0)
    hi_ts = int(pst.get("hi_ts", 0) or 0)
    pool = None
    if time.time() - hi_ts > HI_INTERVAL:
        # 48시간 전체를 받아 CVSS 8.0 이상 건수를 새로 집계 (무거워서 일정 간격으로만 수행)
        try:
            pool, total = nvd_pull(48)
            hi2 = sum(1 for x in pool if x["score"] >= NVD_MIN)
            hi_ts = int(time.time())
            print("NVD: 48시간 전체", total, "건 중", len(pool), "건 수신 / CVSS", NVD_MIN, "이상", hi2, "건")
        except Exception as e:
            print("[실패] NVD 48시간 조회", e)
            pool = None
    if pool is None:
        good = []
        for h in NVD_WINDOWS:
            data = nvd_get(nvd_window(h), 120)
            pool = parse_nvd(data)
            good = pick_new(pool)
            print("NVD: 최근", h, "시간", len(pool), "건 중 기준 통과", len(good), "건")
            if len(good) >= NVD_MAX:
                break
    else:
        good = pick_new(pool)
    return {"nvd": good, "hi2": hi2, "hi_ts": hi_ts}


def fetch_nvd_related(prev):
    """NVD 를 제품 키워드로 검색해 취급 솔루션·관련 SW 취약점을 모음 (결과는 일정 시간 재사용)"""
    old = prev.get("nvd_rel") or []
    old_ts = int(prev.get("nvd_rel_ts", 0) or 0)
    if old and time.time() - old_ts < REL_INTERVAL:
        print("[재사용] NVD 제품 키워드 결과", len(old), "건")
        return old, old_ts
    found, ok = {}, 0
    now = dt.datetime.now(dt.timezone.utc)
    start = now - dt.timedelta(days=REL_DAYS)
    for kw in REL_KEYWORDS:
        try:
            data = nvd_get({"keywordSearch": kw,
                            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
                            "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
                            "resultsPerPage": 500}, 60)
            ok += 1
        except Exception as e:
            print("[실패] NVD 키워드", kw, e)
            continue
        for it in parse_nvd(data):
            if it["tag"] and it["score"] >= REL_MIN:
                found[it["cve"]] = it
    if ok == 0:
        if old:
            return old, old_ts
        raise RuntimeError("NVD 제품 키워드 조회 실패")
    items = sorted(found.values(), key=lambda x: (x["ts"], x["score"]), reverse=True)
    print("NVD 제품 키워드:", ok, "/", len(REL_KEYWORDS), "개 조회 /", len(items), "건 해당")
    return items[:60], int(time.time())


def job_nvd(prev):
    out = {"nvd": None, "hi2": None, "hi_ts": None, "rel": None, "rel_ts": 0}
    try:
        out.update(fetch_nvd_list(prev))
    except Exception as e:
        print("[실패] NVD 신규 고위험", e)
    try:
        out["rel"], out["rel_ts"] = fetch_nvd_related(prev)
    except Exception as e:
        print("[실패] NVD 제품 키워드", e)
    return out


# ----------------------------- 취급 솔루션 영향 취약점 (KEV + NVD 키워드 + Cisco 권고) -----------------------------
def kev_impacts():
    kev = _KEV_CACHE
    if not kev:
        raise RuntimeError("KEV 데이터 없음")
    cut = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=KEV_DAYS)).isoformat()
    out = []
    vulns = sorted(kev.get("vulnerabilities", []), key=lambda v: v.get("dateAdded", ""), reverse=True)
    for v in vulns:
        a = v.get("dateAdded", "")
        if a < cut:
            break
        name = v.get("vulnerabilityName", "")
        vendor = v.get("vendorProject", "")
        product = v.get("product", "")
        short = v.get("shortDescription", "")
        tag, label, sol = match_product(" ".join([vendor, product, name, short]))
        if not tag:
            continue
        atk, eff, lvl = classify(name, short)
        try:
            ts = int(dt.datetime.strptime(a, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc).timestamp())
        except Exception:
            ts = 0
        out.append({"cve": v.get("cveID", ""), "title": (vendor + " " + product).strip(), "score": 0, "ts": ts,
                    "tag": tag, "label": label, "sol": sol, "atk": atk, "eff": eff, "lvl": lvl,
                    "exploited": True, "ransom": v.get("knownRansomwareCampaignUse", "") == "Known",
                    "link": "", "sev": ""})
    return out


def build_impact(psirt, nvd_rel):
    by = {}
    for x in kev_impacts():
        by[x["cve"]] = x
    cut = time.time() - REL_DAYS * 86400
    for n in nvd_rel or []:
        if n.get("ts", 0) < cut:
            continue
        k = n["cve"]
        if k in by:
            by[k]["score"] = n["score"]
            continue
        by[k] = {"cve": k, "title": n.get("prod") or n.get("desc", "")[:50], "score": n["score"], "ts": n["ts"],
                 "tag": n["tag"], "label": n["label"], "sol": n["sol"], "atk": n["atk"], "eff": n["eff"],
                 "lvl": n["lvl"], "exploited": False, "ransom": False, "link": "", "sev": ""}
    items = list(by.values())
    pcut = time.time() - PSIRT_DAYS * 86400
    for p in psirt or []:
        if p.get("ts", 0) < pcut:
            continue
        items.append({"cve": "", "title": p.get("title", ""), "score": 0, "ts": p.get("ts", 0), "tag": "솔루션",
                      "label": "Cisco", "sol": "Cisco 보안 패치", "atk": p.get("atk", ""), "eff": p.get("eff", ""),
                      "lvl": p.get("lvl", 3), "exploited": False, "ransom": False, "link": p.get("link", ""),
                      "sev": p.get("sev", "")})
    items.sort(key=lambda x: x["ts"], reverse=True)
    return items[:IMPACT_MAX]


# ----------------------------- 수집: KISA 보안공지 -----------------------------
def scrape_kisa():
    """RSS 가 안 될 때: 보안공지 목록 페이지에서 상세 링크를 직접 찾음"""
    page = fetch_html(KISA_PAGE, KISA_DOMAIN, 20)
    out, seen = [], set()
    for m in A_RE.finditer(page):
        hm = HREF_RE.search(m.group(1))
        if not hm:
            continue
        href = html.unescape(hm.group(1)).strip()
        if "notice/detail" not in href:
            continue
        title = clean(m.group(2))
        if len(title) < 4 or href in seen:
            continue
        seen.add(href)
        date = ""
        dm = DATE_RE.search(page[m.end(): m.end() + 400])
        if dm:
            date = "%s-%02d-%02d" % (dm.group(1), int(dm.group(2)), int(dm.group(3)))
        out.append({"title": title, "link": urllib.parse.urljoin(KISA_PAGE, href), "ts": 0, "date": date})
    return out


def fetch_kisa():
    items, how = [], ""
    for url in KISA_RSS:
        try:
            got = parse_rss_text(fetch_html(url, KISA_DOMAIN, 20), "KISA")
            if got:
                items, how = got, "RSS"
                break
            print("[참고] KISA RSS 항목 없음:", url)
        except Exception as e:
            print("[실패] KISA RSS", url, e)
    if not items:
        try:
            items, how = scrape_kisa(), "HTML"
        except Exception as e:
            print("[실패] KISA 페이지", e)
    if not items:
        raise RuntimeError("KISA 보안공지 수집 실패")
    out = []
    for it in items:
        ts = it.get("ts", 0)
        date = it.get("date", "")
        if ts:
            date = dt.datetime.fromtimestamp(ts, KST).strftime("%Y-%m-%d")
        out.append({"title": it["title"], "link": urllib.parse.urljoin(KISA_PAGE, it.get("link", "")),
                    "ts": ts, "date": date})
    if all(x["ts"] for x in out):
        out.sort(key=lambda x: x["ts"], reverse=True)
    print("[수집] KISA 보안공지", len(out), "건 (" + how + ")")
    return out[:KISA_MAX]


# ----------------------------- 수집: 국내 보안·IT 행사 -----------------------------
_DATE_RE = re.compile(r"(?:(20\d\d)\s*[.\-/년]\s*)?(\d{1,2})\s*[.\-/월]\s*(\d{1,2})\s*일?")


def dates_in(s, year):
    """문자열 안의 날짜(2026.12.5 / 12.5 / 12월 5일 등)를 순서대로 반환. 연도가 없으면 직전 연도 또는 올해를 사용"""
    out, cur = [], year
    for m in _DATE_RE.finditer(s):
        if m.group(1):
            cur = int(m.group(1))
        try:
            out.append(dt.date(cur, int(m.group(2)), int(m.group(3))))
        except ValueError:
            continue
    return out


def find_range(text, keys, today):
    """본문에서 keys 뒤에 나오는 기간 (시작일, 종료일). 못 찾으면 None"""
    for k in keys:
        pos = 0
        while True:
            i = text.find(k, pos)
            if i < 0:
                break
            pos = i + len(k)
            seg = STOP_RE.split(text[pos: pos + 70])[0]
            ds = dates_in(seg, today.year)
            if ds:
                s = ds[0]
                e = ds[1] if len(ds) > 1 else ds[0]
                if e < s:
                    try:
                        e = e.replace(year=e.year + 1)
                    except ValueError:
                        pass
                return s, e
    return None


def title_end(title, today):
    """제목의 '~12.5' 또는 '12.5까지' 형태에서 마감일을 찾음"""
    i = title.find("~")
    if i >= 0:
        ds = dates_in(title[i + 1: i + 26], today.year)
        if ds:
            return ds[0]
    m = re.search(r"([\d./\-년월일 ]{4,14})\s*까지", title)
    if m:
        ds = dates_in(m.group(1), today.year)
        if ds:
            return ds[-1]
    return None


def event_type(title, given=""):
    if given:
        return given
    for label, keys in EVENT_TYPES:
        if any(k in title for k in keys):
            return label
    return "행사"


def tech_match(title):
    """기술 키워드 일치 여부. 영문 약어는 앞뒤에 영문자가 붙지 않아야 일치"""
    for kw in TECH_KW:
        if kw.isascii():
            if re.search(r"(?<![A-Za-z])" + re.escape(kw) + r"(?![A-Za-z])", title):
                return True
        elif kw in title:
            return True
    return False


def is_sec(title):
    low = title.lower()
    return any(k in low for k in SEC_KW)


def is_target_title(title, href=""):
    """짧은 제목 제외, 제외 키워드(제목+링크), 지난 연도 제목, 기술 키워드 필수"""
    if len(title) < 5:
        return False
    if any(k in (href + " " + title) for k in EXCLUDE_KW):
        return False
    year = dt.datetime.now(KST).year
    if any(str(y) in title for y in range(2020, year)):
        return False
    return tech_match(title)


def load_registered_events():
    """events.json 에 직접 등록한 확정 일정 (행사일 또는 신청 마감일이 지나면 숨김)"""
    today = dt.datetime.now(KST).date()
    out = []
    if not EVENTS_FILE.exists():
        return out
    try:
        arr = json.loads(EVENTS_FILE.read_text(encoding="utf-8"))
    except Exception as e:
        print("[경고] events.json 형식 오류:", e)
        return out
    for e in arr:
        try:
            s = dt.date.fromisoformat(str(e["date"]))
            en = dt.date.fromisoformat(str(e.get("end") or e["date"]))
            ae = dt.date.fromisoformat(str(e["apply_end"])) if e.get("apply_end") else None
        except Exception:
            print("[경고] events.json 날짜 형식 오류:", e)
            continue
        if en < today or (ae and ae < today):
            continue
        title = e.get("title", "")
        out.append({"kind": "event", "type": event_type(title, e.get("type", "")),
                    "date": s.isoformat(), "end": en.isoformat(), "time": e.get("time", ""),
                    "title": title, "place": e.get("place", ""), "link": e.get("link", ""),
                    "apply_end": ae.isoformat() if ae else ""})
    out.sort(key=lambda x: (x["date"], x["title"]))
    return out[:10]


def read_detail(it, site, today):
    """공고 상세 페이지를 열어 신청(접수) 기간과 행사 일정을 찾음"""
    page = fetch_html(it["link"], site["domain"], 8)
    page = re.sub(r"(?is)<(script|style).*?</\1>", " ", page)
    text = clean(re.sub(r"(?i)<br\s*/?>|</(?:p|div|li|tr|td|th)>", " ", page))[:8000]
    ap = find_range(text, APPLY_KEYS, today)
    if ap:
        it["apply_end"] = ap[1].isoformat()
    ev = find_range(text, EVENT_KEYS, today)
    if ev:
        it["event_date"] = ev[0].isoformat()
        it["event_end"] = ev[1].isoformat()


def scrape_site(site):
    """기관 게시판 목록에서 게시글 링크(require_param 포함)를 찾아 IT·AI·보안 교육/공고만 추림"""
    page = fetch_html(site["url"], site["domain"], 10)
    today = dt.datetime.now(KST).date()
    out, seen = [], set()
    n_a = n_p = n_t = 0          # 진단용: 전체 링크 / 게시글형 링크 / 필터 통과
    for m in A_RE.finditer(page):
        hm = HREF_RE.search(m.group(1))
        if not hm:
            continue
        href = html.unescape(hm.group(1)).strip()
        if not href or href.lower().startswith(("javascript", "#", "mailto")):
            continue
        n_a += 1
        if site["require_param"] not in href:
            continue
        n_p += 1
        title = clean(m.group(2))
        if not is_target_title(title, href):
            continue
        n_t += 1
        key = re.sub(r"\W", "", title)[:30]
        if key in seen:
            continue
        seen.add(key)
        if len(out) >= 5:
            continue
        posted = ""
        dm = DATE_RE.search(page[m.end(): m.end() + 500])
        if dm:
            posted = "%s-%02d-%02d" % (dm.group(1), int(dm.group(2)), int(dm.group(3)))
        te = title_end(title, today)
        out.append({"kind": "board", "site": site["name"].split("_")[0], "type": event_type(title),
                    "sec": is_sec(title), "title": title,
                    "link": urllib.parse.urljoin(site["url"], href), "posted": posted,
                    "apply_end": te.isoformat() if te else ""})
    print("[진단]", site["name"], "/ 페이지", len(page), "자 / 링크", n_a, "/ 게시글형", n_p, "/ 필터 통과", n_t)
    for it in out:
        try:
            read_detail(it, site, today)
        except Exception as e:
            print("[참고] 상세 확인 실패", it["title"][:20], e)
    return out


def fetch_bexco():
    """벡스코 행사일정에서 IT·AI·보안 관련 행사 추출 (페이지 구조를 날짜 범위 기준으로 해석)"""
    page = fetch_html(BEXCO_URL, BEXCO_DOMAIN, 20)
    page = re.sub(r"(?is)<(script|style).*?</\1>", " ", page)
    toks = [clean(t) for t in re.split(r"<[^>]+>", page)]
    toks = [t for t in toks if t]
    rng = re.compile(r"(20\d\d-\d\d-\d\d)\s*~\s*(20\d\d-\d\d-\d\d)")
    noise = re.compile(r"^(상세보기|진행중|이벤트|회의|전시|공연|D-\d+|D-Day|예정|종료|포스터형|리스트형)$")
    today = dt.datetime.now(KST).date().isoformat()
    out, seen = [], set()
    for i, t in enumerate(toks):
        m = rng.search(t)
        if not m:
            continue
        title = ""
        for j in range(i - 1, max(i - 6, -1), -1):
            c = toks[j]
            if noise.match(c) or len(c) < 4 or rng.search(c):
                continue
            title = c
            break
        if not title or m.group(2) < today:
            continue
        if not is_target_title(title):
            continue
        place = t[m.end():].strip()
        if not place and i + 1 < len(toks) and not rng.search(toks[i + 1]):
            place = toks[i + 1]
        key = title + m.group(1)
        if key in seen:
            continue
        seen.add(key)
        out.append({"kind": "bexco", "type": event_type(title), "sec": is_sec(title),
                    "date": m.group(1), "end": m.group(2), "time": "", "title": title,
                    "place": ("벡스코 " + place[:30]) if place else "벡스코", "link": BEXCO_URL})
    out.sort(key=lambda x: (not x["sec"], x["date"]))
    return out[:6]


def scrape_all_events():
    bex, boards, ok = [], [], 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        fb = ex.submit(fetch_bexco)
        fs = [(s, ex.submit(scrape_site, s)) for s in TARGET_SITES]
        try:
            bex = fb.result()
            print("[수집] 벡스코", len(bex), "건")
        except Exception as e:
            print("[실패] 벡스코", e)
        for s, f in fs:
            try:
                got = f.result()
                ok += 1
                print("[수집]", s["name"], len(got), "건")
                boards += got
            except Exception as e:
                print("[실패]", s["name"], e)
    boards.sort(key=lambda x: x["posted"], reverse=True)      # 게시일 최신순 (게시일 없는 항목은 뒤)
    boards.sort(key=lambda x: not x["sec"])                    # 보안 관련 공고를 앞으로 (순서 유지)
    return {"ts": int(time.time()), "bex": bex, "boards": boards, "ok": ok, "total": len(TARGET_SITES)}


def open_boards(boards, today):
    """신청 마감·행사일이 지난 공고와 너무 오래된 공고를 제외"""
    t = today.isoformat()
    cutoff = (today - dt.timedelta(days=BOARD_AGE_DAYS)).isoformat()
    seen, out = set(), []
    for b in boards:
        if b.get("apply_end") and b["apply_end"] < t:
            continue
        if b.get("event_end") and b["event_end"] < t:
            continue
        if not b.get("apply_end") and b.get("posted") and b["posted"] < cutoff:
            continue
        key = re.sub(r"\W", "", b["title"])[:30]
        if key in seen:
            continue
        seen.add(key)
        out.append(b)
    return out[:10]


def fetch_events(prev):
    today = dt.datetime.now(KST).date()
    reg = load_registered_events()
    old = prev.get("ev_cache") or {}
    if old.get("boards") is not None and time.time() - old.get("ts", 0) < EVENTS_INTERVAL:
        cache = old
        print("[재사용] 행사 수집 결과 (", int((time.time() - old.get("ts", 0)) / 60), "분 전 수집)")
    else:
        cache = scrape_all_events()
        if cache["ok"] == 0 and old.get("boards") is not None:
            cache = old                                       # 전부 실패하면 이전 결과를 유지하고 다음에 다시 시도
    bex = [b for b in cache.get("bex", []) if b.get("end", "") >= today.isoformat()]
    boards = open_boards(cache.get("boards", []), today)
    stamp = dt.datetime.fromtimestamp(cache.get("ts", 0), KST).strftime("%m/%d %H:%M") if cache.get("ts") else "-"
    log = ["직접등록 %d건" % len(reg), "벡스코 %d건" % len(bex),
           "기관 게시판 %d건 (%d곳 중 %d곳 응답)" % (len(boards), cache.get("total", len(TARGET_SITES)),
                                                   cache.get("ok", 0)),
           "수집 %s" % stamp]
    if cache.get("ok", 0) == 0:
        log.append("기관 사이트 접속 실패(해외 서버 차단 가능)")
    print("행사:", " / ".join(log))
    return reg + bex + boards, cache, log


# ----------------------------- 수집: 날씨 (부산·서울) -----------------------------
def fetch_city_weather(name, lat, lon):
    q = urllib.parse.urlencode({
        "latitude": lat, "longitude": lon,
        "current": "temperature_2m,weather_code",
        "daily": "weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max",
        "timezone": "Asia/Seoul", "forecast_days": 7,
    })
    d = json.loads(http_get("https://api.open-meteo.com/v1/forecast?" + q).decode("utf-8"))
    dd = d["daily"]
    days = []
    for i, t in enumerate(dd["time"]):
        days.append({
            "date": t, "code": dd["weather_code"][i],
            "max": round(dd["temperature_2m_max"][i]), "min": round(dd["temperature_2m_min"][i]),
            "pop": dd["precipitation_probability_max"][i],
        })
    return {"name": name, "temp": round(d["current"]["temperature_2m"]), "code": d["current"]["weather_code"],
            "days": days}


def fetch_weather():
    cities = []
    for name, lat, lon in CITIES:
        try:
            cities.append(fetch_city_weather(name, lat, lon))
        except Exception as e:
            print("[실패] 날씨", name, e)
    if not cities:
        raise RuntimeError("날씨 수집 실패")
    return {"cities": cities}


# ----------------------------- 실행 -----------------------------
def load_prev():
    """수집 실패 시 직전 data.json 을 재사용 (배포된 Pages 에서 가져옴)"""
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if "/" not in repo:
        return {}
    owner, name = repo.split("/", 1)
    try:
        url = "https://%s.github.io/%s/data.json?%d" % (owner, name, int(time.time()))
        return json.loads(http_get(url, 15).decode("utf-8"))
    except Exception:
        return {}


def main():
    t0 = time.time()
    prev = load_prev()
    data = {"generated": int(time.time()), "errors": []}

    kev_ok = True
    try:
        load_kev()
        print("[성공] kev")
    except Exception as e:
        kev_ok = False
        print("[실패] kev", e)
        data["errors"].append("kev")

    res = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as ex:
        futs = {
            "news": ex.submit(fetch_news),
            "psirt": ex.submit(fetch_psirt),
            "kisa": ex.submit(fetch_kisa),
            "alert": ex.submit(fetch_alert, prev),
            "events": ex.submit(fetch_events, prev),
            "weather": ex.submit(fetch_weather),
            "nvd": ex.submit(job_nvd, prev),
        }
        for key, f in futs.items():
            try:
                res[key] = f.result(timeout=480)
                print("[성공]", key)
            except Exception as e:
                print("[실패]", key, e)
                data["errors"].append(key)
                res[key] = None

    for key, empty in (("news", []), ("psirt", []), ("kisa", []), ("weather", {})):
        data[key] = res[key] if res.get(key) is not None else prev.get(key, empty)

    # 사이버위기 경보 단계: 못 읽으면 마지막 값 유지 + 화면에 '확인 필요' 표시
    data["alert"] = res["alert"] if res.get("alert") is not None else dict(prev.get("alert") or {}, ok=False)
    if not data["alert"].get("ok"):
        data["errors"].append("alert")

    if res.get("events") is not None:
        data["events"], data["ev_cache"], data["ev_log"] = res["events"]
    else:
        data["events"] = prev.get("events", [])
        data["ev_cache"] = prev.get("ev_cache", {})
        data["ev_log"] = prev.get("ev_log", [])

    pst = prev.get("stats") or {}
    hi2, hi_ts = int(pst.get("hi2", 0) or 0), int(pst.get("hi_ts", 0) or 0)
    nres = res.get("nvd") or {}
    if nres.get("nvd") is not None:
        data["nvd"] = nres["nvd"]
        hi2, hi_ts = nres["hi2"], nres["hi_ts"]
    else:
        data["nvd"] = prev.get("nvd", [])
        data["errors"].append("nvd")
    if nres.get("rel") is not None:
        data["nvd_rel"], data["nvd_rel_ts"] = nres["rel"], nres["rel_ts"]
    else:
        data["nvd_rel"], data["nvd_rel_ts"] = prev.get("nvd_rel", []), prev.get("nvd_rel_ts", 0)

    try:
        if not kev_ok:
            raise RuntimeError("KEV 없음")
        data["impact"] = build_impact(data.get("psirt", []), data.get("nvd_rel", []))
        print("[성공] impact", len(data["impact"]), "건")
    except Exception as e:
        print("[실패] impact", e)
        data["errors"].append("impact")
        data["impact"] = prev.get("impact", [])

    data["stats"] = {"hi2": hi2, "hi_ts": hi_ts}

    OUT.mkdir(exist_ok=True)
    (OUT / "data.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    (OUT / "index.html").write_text(INDEX_HTML.replace("__AUTO__", json.dumps(AUTO)), encoding="utf-8")
    (OUT / ".nojekyll").write_text("", encoding="utf-8")
    print("완료:", len(data["news"]), "news,", len(data["impact"]), "impact,", len(data["nvd"]), "nvd,",
          len(data["kisa"]), "kisa,", len(data["events"]), "events / 경보단계:",
          data["alert"].get("level") or "-", "/ 소요", int(time.time() - t0), "초")


# ----------------------------- 화면 (TV 브라우저 호환을 위해 단순 문법 사용) -----------------------------
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BEE TECHNOLOGY 보안 전광판</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
html,body{width:100%;height:100%;background:#050A16;overflow:hidden;font-family:'Noto Sans KR','Malgun Gothic','Apple SD Gothic Neo',sans-serif;color:#E5EEF9}
/* 모든 그리드 칸은 minmax(0,1fr) 로 고정해, 글자가 길어도 화면 폭(1080px)을 넘어 오른쪽이 잘리지 않게 함 */
#board{position:absolute;left:50%;top:50%;width:1080px;height:1920px;transform-origin:center center;
 background:radial-gradient(ellipse at 20% 0%,#0F2A4A 0%,#0A1428 45%,#050A16 100%);
 padding:14px;display:grid;grid-template-columns:minmax(0,1fr);grid-template-rows:116px 66px 160px 320px 282px 260px 248px 1fr 52px 28px;row-gap:10px}
#board>*{min-width:0}
.panel{background:rgba(15,28,52,.85);border:1px solid rgba(34,211,238,.18);border-radius:20px;padding:16px 22px;overflow:hidden;position:relative;min-width:0}
.hd{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px}
.ttl{font-size:26px;font-weight:900;letter-spacing:-.5px;color:#22D3EE;padding-left:12px;border-left:6px solid #22D3EE;line-height:1.1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ttl small{font-size:18px;font-weight:500;color:#7C93B2;margin-left:10px}
.pg{display:flex;align-items:center;flex:none;margin-left:10px}
.pb{width:44px;height:38px;border:0;border-radius:10px;background:rgba(34,211,238,.15);color:#22D3EE;font-size:28px;font-weight:900;line-height:36px;cursor:pointer;margin-left:6px}
.pb:hover,.pb:focus{outline:2px solid #22D3EE;outline-offset:1px}
.pb.sm{width:34px;height:30px;font-size:22px;line-height:28px;margin-left:4px}
.pd{display:inline-block;margin:0 6px;min-width:44px;text-align:center;font-size:20px;font-weight:700;color:#7C93B2}
.fade{transition:opacity .25s ease;min-height:0}
.fade.out{opacity:0}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.35}}
/* 헤더 */
#head{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;padding:0 10px}
.brand{display:flex;align-items:center}
.brand svg{margin-right:16px;flex:none}
.brand b{font-size:40px;font-weight:900;letter-spacing:-1px;display:block;line-height:1.1}
.brand span{font-size:20px;color:#7C93B2}
.clock{text-align:right}
#clock{font-size:60px;font-weight:900;color:#22D3EE;line-height:60px;letter-spacing:-2px}
#date{font-size:22px;font-weight:700;line-height:28px}
/* 상태 바: 사이버위기 경보 단계 + 신규 고위험 건수 */
#status{display:flex;align-items:center;padding:6px 18px}
.chip{display:flex;align-items:baseline;font-size:20px;font-weight:700;padding:4px 16px;border-radius:12px;background:rgba(255,255,255,.1);margin-right:22px;white-space:nowrap;flex:none}
.chip a.lk{display:flex;align-items:baseline}
.chip b{font-size:30px;font-weight:900;margin-left:8px}
.chip small{font-size:13px;margin-left:8px;opacity:.75;font-weight:500}
.chip.lv0{background:#34D399;color:#04281c}
.chip.lv1{background:#FACC15;color:#111}
.chip.lv2{background:#F97316;color:#111}
.chip.lv3{background:#EF4444;color:#fff}
.chip.lvx{background:rgba(255,255,255,.12);color:#C7D6EA}
.st{display:flex;align-items:baseline;white-space:nowrap;margin-left:auto}
.st .lb{font-size:19px;color:#C7D6EA;margin-right:10px}
.st b{font-size:40px;font-weight:900;color:#22D3EE;line-height:1}
.st em{font-style:normal;font-size:19px;color:#9FB4CE;margin-left:4px}
.st .nt{font-size:14px;color:#7C93B2;margin-left:12px}
/* 날씨 */
#wx{display:grid;grid-template-columns:280px minmax(0,1fr);column-gap:18px;padding:12px 18px}
.now{border-right:1px solid rgba(34,211,238,.18);padding-right:14px;min-width:0}
.wh{display:flex;align-items:center;justify-content:space-between;margin-bottom:2px}
.now .ttl{font-size:24px}
.wpg{display:flex;align-items:center;flex:none}
.wpg .pd{min-width:42px;margin:0 2px;font-size:16px}
.now .big{font-size:56px;font-weight:900;line-height:1}
.now .cond{font-size:20px;font-weight:700;color:#A9C1DE;line-height:26px}
.week{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));column-gap:8px}
.day{text-align:center;border-radius:14px;padding:4px 2px;background:rgba(255,255,255,.04)}
.day.today{border:2px solid #22D3EE;background:rgba(34,211,238,.1)}
.day.rain{background:rgba(59,130,246,.22)}
.day .dn{font-size:20px;font-weight:700;line-height:24px}
.day .dd{font-size:14px;color:#7C93B2;line-height:16px}
.day .tt{font-size:20px;font-weight:700;line-height:24px}
.day .tt i{font-style:normal;color:#7C93B2;font-weight:500}
.day .pp{font-size:15px;color:#60A5FA;line-height:18px}
/* 뉴스 행 (4건씩) */
.row{display:grid;grid-template-columns:100px minmax(0,1fr) 76px;column-gap:12px;align-items:center;padding:3px 0;border-bottom:1px solid rgba(255,255,255,.07)}
.row:last-child{border-bottom:0}
.src{font-size:17px;font-weight:700;text-align:center;border-radius:8px;padding:4px 0;background:rgba(34,211,238,.15);color:#22D3EE}
.t{font-size:21px;font-weight:700;line-height:1.2;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;word-break:keep-all}
.ago{font-size:16px;color:#7C93B2;text-align:right;white-space:nowrap}
/* 취급 솔루션 영향 취약점 */
.kev{display:grid;grid-template-columns:205px minmax(0,1fr) 84px;column-gap:12px;align-items:center;padding:5px 0;border-bottom:1px solid rgba(255,255,255,.07)}
.kev:last-child{border-bottom:0}
.kev>div{min-width:0}
.cve{font-family:Consolas,monospace;font-size:22px;font-weight:700;color:#22D3EE;white-space:nowrap}
.kev .a{font-size:24px;font-weight:700;line-height:30px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.kev .b{font-size:19px;line-height:24px;color:#C7D6EA;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.due{font-size:17px;text-align:right;color:#F97316;font-weight:700;white-space:nowrap}
.tag{display:inline-block;font-size:15px;font-weight:900;padding:1px 8px;border-radius:6px;margin-right:8px;vertical-align:middle}
.tag.our{background:#F97316;color:#111}
.tag.rel{background:#A78BFA;color:#111}
.tag.rw{background:#EF4444;color:#fff}
.atk{display:inline-block;font-size:17px;font-weight:900;padding:1px 9px;border-radius:6px;margin-right:8px;vertical-align:middle;line-height:22px}
.l1{background:#EF4444;color:#fff}.l2{background:#F97316;color:#111}.l3{background:#FACC15;color:#111}
.sol{color:#22D3EE;font-weight:700}
.scb{display:inline-block;min-width:54px;text-align:center;border-radius:6px;padding:0 6px;font-size:19px;font-weight:900;line-height:26px}
/* 신규 고위험 CVE (NVD) */
a.nv,div.nv{display:block;padding:4px 0;border-bottom:1px solid rgba(255,255,255,.07)}
.nv:last-child{border-bottom:0}
.nv1{display:flex;align-items:center;height:28px}
.nv1 b{display:inline-block;min-width:54px;text-align:center;border-radius:6px;margin-right:8px;padding:0 6px;font-size:19px;line-height:26px}
.nvc{font-family:Consolas,monospace;color:#22D3EE;font-weight:700;font-size:19px;margin-right:8px}
.nvd2{margin-left:auto;font-size:15px;color:#7C93B2;white-space:nowrap}
.nv2{font-size:17px;line-height:22px;color:#C7D6EA;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sc9{background:#EF4444;color:#fff}.sc7{background:#F97316;color:#111}
/* 두 칸 (Cisco 권고 + KISA 보안공지) */
.two{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);column-gap:14px}
.two .panel{padding:14px 18px}
.mini{padding:3px 0;border-bottom:1px solid rgba(255,255,255,.07);font-size:20px;line-height:26px}
.mini:last-child{border-bottom:0}
.kt{font-size:19px;font-weight:700;line-height:24px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.ks{font-size:15px;line-height:20px;color:#7C93B2}
.empty{color:#7C93B2;font-size:20px;padding:10px 0;line-height:1.5}
/* 국내 보안행사 */
.ev{display:grid;grid-template-columns:minmax(0,1fr) 100px;column-gap:14px;align-items:center;padding:6px 0;border-bottom:1px solid rgba(255,255,255,.07)}
.ev:last-child{border-bottom:0}
.evl{display:flex;align-items:center;margin-bottom:2px}
.dt{font-size:20px;font-weight:900;color:#22D3EE;white-space:nowrap;margin-right:10px}
.tt2{font-size:23px;font-weight:700;line-height:30px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.pl{font-size:17px;line-height:22px;color:#7C93B2;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.evm{min-width:0}
.bd{font-size:18px;font-weight:900;text-align:center;border-radius:8px;padding:4px 0;background:rgba(34,211,238,.15);color:#22D3EE;white-space:nowrap}
.bd.hot{background:#EF4444;color:#fff}
.bd.soon{background:#F97316;color:#111}
.bd.nw{background:rgba(255,255,255,.08);color:#9FB4CE;font-weight:500;font-size:16px}
.tg{display:inline-block;font-size:15px;font-weight:900;padding:1px 9px;border-radius:6px;margin-right:8px;vertical-align:middle;white-space:nowrap}
.tgE{background:#34D399;color:#04281c}
.tgS{background:#F97316;color:#111}
.tgN{background:rgba(34,211,238,.2);color:#22D3EE}
/* 티커 */
#ticker{padding:0 18px;display:flex;align-items:center;overflow:hidden}
.live{font-size:18px;font-weight:900;color:#22D3EE;margin-right:16px;white-space:nowrap;display:flex;align-items:center;flex:none}
.live i{display:inline-block;width:12px;height:12px;border-radius:50%;background:#34D399;margin-right:8px;animation:blink 1s infinite}
#tkmask{flex:1;min-width:0;overflow:hidden;white-space:nowrap}
#tk{display:inline-block;white-space:nowrap;will-change:transform}
@keyframes tkscroll{from{transform:translateX(0)}to{transform:translateX(-50%)}}
.ti{display:inline-block;font-size:24px;font-weight:700;margin-right:56px}
.tg2{display:inline-block;font-size:16px;font-weight:900;padding:1px 9px;border-radius:6px;margin-right:10px;vertical-align:middle}
.tgC{background:#F97316;color:#111}
.tgK{background:#A78BFA;color:#111}
/* 링크 */
a.lk{color:inherit;text-decoration:none;cursor:pointer}
a.mini{display:block}
a.lk:hover,a.lk:focus{outline:2px solid #22D3EE;outline-offset:2px;border-radius:8px;background:rgba(34,211,238,.08)}
#foot{display:flex;justify-content:space-between;align-items:center;font-size:18px;color:#7C93B2;padding:0 10px}
#foot .bad{color:#FACC15;font-weight:900}
.pulse{display:inline-block;width:10px;height:10px;border-radius:50%;background:#34D399;margin-right:8px;animation:blink 2s infinite}
</style>
</head>
<body>
<div id="board">
  <div id="head">
    <div class="brand">
      <svg width="370" height="100" viewBox="0 0 370 100">
        <defs>
          <linearGradient id="lgO" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#F9A83F"/><stop offset="1" stop-color="#E8590C"/></linearGradient>
          <linearGradient id="lgG1" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#C9C9C9"/><stop offset="1" stop-color="#9A9A9A"/></linearGradient>
          <linearGradient id="lgG2" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#8E8E8E"/><stop offset="1" stop-color="#5F5F5F"/></linearGradient>
          <linearGradient id="lgG3" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#E3E3E3"/><stop offset="1" stop-color="#BDBDBD"/></linearGradient>
        </defs>
        <g stroke="#0A1428" stroke-width="2.6" stroke-linejoin="round">
          <polygon points="48,6 86.1,28 63.6,41 48,32" fill="url(#lgO)"/>
          <polygon points="86.1,28 86.1,72 63.6,59 63.6,41" fill="url(#lgO)"/>
          <polygon points="86.1,72 48,94 48,68 63.6,59" fill="url(#lgG2)"/>
          <polygon points="48,94 9.9,72 32.4,59 48,68" fill="url(#lgG1)"/>
          <polygon points="9.9,72 9.9,28 32.4,41 32.4,59" fill="url(#lgG3)"/>
          <polygon points="9.9,28 48,6 48,32 32.4,41" fill="url(#lgG3)"/>
          <polygon points="48,32 63.6,41 63.6,59 48,68 32.4,59 32.4,41" fill="#E6E6E6"/>
        </g>
        <text x="106" y="58" font-family="'Malgun Gothic','Noto Sans KR',sans-serif" font-size="29" font-weight="900" fill="#FFFFFF">(주)비테크놀로지</text>
        <text x="108" y="83" font-family="Arial,'Noto Sans KR',sans-serif" font-size="17" font-weight="700" letter-spacing="1.6" fill="#9FB4CE">BEE TECHNOLOGY</text>
      </svg>
      <div style="margin-left:22px"><b style="font-size:34px">오늘의 보안 브리핑</b><span>Daily Security Briefing</span></div>
    </div>
    <div class="clock"><div id="clock">--:--</div><div id="date"></div></div>
  </div>

  <div id="status" class="panel">
    <div id="chip" class="chip lvx">사이버위기 경보<b>-</b><small>확인 중</small></div>
    <div class="st"><span class="lb">신규 고위험 (CVSS 8.0+ · 최근 2일)</span><b id="c1">0</b><em>건</em><span class="nt">NVD 전체 집계</span></div>
  </div>

  <div id="wx" class="panel"></div>

  <div class="panel">
    <div class="hd"><div class="ttl">오늘의 보안뉴스<small>최신 20건</small></div>
      <div class="pg"><button class="pb" onclick="nav('news',-1)">&lsaquo;</button><span class="pd" id="d-news"></span><button class="pb" onclick="nav('news',1)">&rsaquo;</button></div></div>
    <div id="news" class="fade"></div>
  </div>

  <div class="panel">
    <div class="hd"><div class="ttl">취급 솔루션 영향 취약점<small>솔루션 자체 + 관련 SW·개발 서비스</small></div>
      <div class="pg"><button class="pb" onclick="nav('impact',-1)">&lsaquo;</button><span class="pd" id="d-impact"></span><button class="pb" onclick="nav('impact',1)">&rsaquo;</button></div></div>
    <div id="impact" class="fade"></div>
  </div>

  <div class="panel">
    <div class="hd"><div class="ttl">신규 고위험 CVE<small>NVD · CVSS 8.0+ · 최신 20건 · 취급 솔루션 건 제외</small></div>
      <div class="pg"><button class="pb" onclick="nav('nvd',-1)">&lsaquo;</button><span class="pd" id="d-nvd"></span><button class="pb" onclick="nav('nvd',1)">&rsaquo;</button></div></div>
    <div id="nvd" class="fade"></div>
  </div>

  <div class="two">
    <div class="panel">
      <div class="hd"><div class="ttl">Cisco 보안 권고<small>PSIRT</small></div>
        <div class="pg"><button class="pb" onclick="nav('psirt',-1)">&lsaquo;</button><span class="pd" id="d-psirt"></span><button class="pb" onclick="nav('psirt',1)">&rsaquo;</button></div></div>
      <div id="psirt" class="fade"></div>
    </div>
    <div class="panel">
      <div class="hd"><div class="ttl">KISA 보안공지<small>KNVD</small></div>
        <div class="pg"><button class="pb" onclick="nav('kisa',-1)">&lsaquo;</button><span class="pd" id="d-kisa"></span><button class="pb" onclick="nav('kisa',1)">&rsaquo;</button></div></div>
      <div id="kisa" class="fade"></div>
    </div>
  </div>

  <div class="panel">
    <div class="hd"><div class="ttl">국내 보안 행사<small>IT·AI·보안 교육/세미나 · 신청 마감 항목 제외</small></div>
      <div class="pg"><button class="pb" onclick="nav('events',-1)">&lsaquo;</button><span class="pd" id="d-events"></span><button class="pb" onclick="nav('events',1)">&rsaquo;</button></div></div>
    <div id="events" class="fade"></div>
  </div>

  <div id="ticker" class="panel"><span class="live"><i></i>LIVE</span><div id="tkmask"><div id="tk"></div></div></div>

  <div id="foot"><span><i class="pulse"></i><span id="upd">데이터 확인 중...</span></span><span>BEE TECHNOLOGY Security Board</span></div>
</div>

<script>
var AUTO=__AUTO__;
var W=1080,H=1920,DATA=null,DAYS=['일','월','화','수','목','금','토'];
function $(id){return document.getElementById(id)}
function pad(n){return n<10?'0'+n:''+n}
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function fit(){var s=Math.min(window.innerWidth/W,window.innerHeight/H);$('board').style.transform='translate(-50%,-50%) scale('+s+')'}
window.addEventListener('resize',fit);fit();
function safe(fn){try{fn()}catch(e){if(window.console)console.log('render error',e)}}

var NVD='https://nvd.nist.gov/vuln/detail/';
/* 링크가 있으면 새 탭으로 열리는 <a>, 없으면 일반 <div> */
function A(cls,url,inner){
 if(!/^https?:\/\//i.test(url||''))return '<div class="'+cls+'">'+inner+'</div>';
 return '<a class="'+cls+' lk" href="'+esc(url)+'" target="_blank" rel="noopener">'+inner+'</a>'}

function tick(){
 var d=new Date();
 $('clock').textContent=pad(d.getHours())+':'+pad(d.getMinutes());
 $('date').textContent=d.getFullYear()+'.'+pad(d.getMonth()+1)+'.'+pad(d.getDate())+' ('+DAYS[d.getDay()]+')';
 if(DATA){var m=Math.floor((d.getTime()/1000-DATA.generated)/60),el=$('upd');
  if(m>40){el.innerHTML='<span class="bad">갱신 지연 ('+m+'분 전 데이터)</span>'}
  else{el.textContent='마지막 갱신 '+(m<1?'방금':m+'분 전')+(DATA.errors&&DATA.errors.length?' (일부 수집 실패: '+DATA.errors.join(', ')+')':'')}}
}
function ago(ts){if(!ts)return '';var m=Math.floor((Date.now()/1000-ts)/60);if(m<60)return Math.max(m,1)+'분 전';var h=Math.floor(m/60);return h<24?h+'시간 전':Math.floor(h/24)+'일 전'}

/* 날씨 아이콘 */
function kind(c){if(c<=1)return 'sun';if(c==2)return 'part';if(c==3)return 'cloud';if(c==45||c==48)return 'fog';
 if((c>=71&&c<=77)||c==85||c==86)return 'snow';return 'rain'}
function label(c){var k=kind(c);return {sun:'맑음',part:'구름조금',cloud:'흐림',fog:'안개',snow:'눈',rain:c>=95?'뇌우':'비'}[k]}
var CL='<path d="M14 38a8 8 0 0 1 2-15 11 11 0 0 1 21 3 7 7 0 0 1-1 12z" fill="#CBD5E1"/>';
function ico(c,s){var k=kind(c),b='';
 if(k=='sun')b='<circle cx="28" cy="28" r="10" fill="#FBBF24"/><g stroke="#FBBF24" stroke-width="3" stroke-linecap="round"><path d="M28 6v6M28 44v6M6 28h6M44 28h6M12 12l4 4M40 40l4 4M44 12l-4 4M16 40l-4 4"/></g>';
 else if(k=='part')b='<circle cx="20" cy="20" r="9" fill="#FBBF24"/>'+CL;
 else if(k=='cloud')b=CL;
 else if(k=='fog')b='<g stroke="#94A3B8" stroke-width="4" stroke-linecap="round"><path d="M10 20h36M6 30h44M12 40h32"/></g>';
 else if(k=='snow')b=CL+'<g fill="#fff"><circle cx="20" cy="46" r="3"/><circle cx="30" cy="50" r="3"/><circle cx="40" cy="46" r="3"/></g>';
 else b=CL+'<g stroke="#60A5FA" stroke-width="3.5" stroke-linecap="round"><path d="M20 43l-3 8M30 43l-3 8M40 43l-3 8"/></g>';
 return '<svg width="'+s+'" height="'+s+'" viewBox="0 0 56 56">'+b+'</svg>'}

function todayStr(){var t=new Date();return t.getFullYear()+'-'+pad(t.getMonth()+1)+'-'+pad(t.getDate())}
function dnum(s){var p=s.split('-');return Date.UTC(+p[0],+p[1]-1,+p[2])/864e5}
function md(s){var p=s.split('-'),dd=new Date(+p[0],+p[1]-1,+p[2]);return pad(+p[1])+'/'+pad(+p[2])+'('+DAYS[dd.getDay()]+')'}

/* ---------- 날씨 (부산 / 서울 버튼 넘김) ---------- */
var WXI=0;
function wxList(w){
 if(!w)return [];
 if(w.cities)return w.cities;
 if(w.days)return [{name:'부산',temp:w.temp,code:w.code,days:w.days}];
 return []}
function renderWx(w){
 var L=wxList(w);
 if(!L.length){$('wx').innerHTML='<div class="empty">날씨 데이터 없음</div>';return}
 if(WXI>=L.length)WXI=0;
 var c=L[WXI],ts=todayStr();
 var pager=L.length>1?'<div class="wpg"><button class="pb sm" onclick="wxnav(-1)">&lsaquo;</button><span class="pd">'+(WXI+1)+' / '+L.length+'</span><button class="pb sm" onclick="wxnav(1)">&rsaquo;</button></div>':'';
 var h='<div class="now"><div class="wh"><div class="ttl">'+esc(c.name)+' 날씨</div>'+pager+'</div><div style="display:flex;align-items:center">'+ico(c.code,52)+'<div class="big" style="margin-left:6px">'+c.temp+'°</div></div><div class="cond">'+label(c.code)+' · 최고 '+c.days[0].max+'° / 최저 '+c.days[0].min+'°</div></div><div class="week">';
 for(var i=0;i<c.days.length;i++){var d=c.days[i],dt=new Date(d.date+'T00:00:00'),rain=kind(d.code)=='rain'||kind(d.code)=='snow';
  h+='<div class="day'+(d.date==ts?' today':'')+(rain?' rain':'')+'"><div class="dn">'+(d.date==ts?'오늘':DAYS[dt.getDay()])+'</div><div class="dd">'+pad(dt.getMonth()+1)+'/'+pad(dt.getDate())+'</div>'+ico(d.code,38)+'<div class="tt">'+d.max+'° <i>'+d.min+'°</i></div><div class="pp">강수 '+d.pop+'%</div></div>'}
 $('wx').innerHTML=h+'</div>'}
function wxnav(d){
 if(!DATA)return;
 var L=wxList(DATA.weather);if(L.length<2)return;
 WXI=(WXI+d+L.length)%L.length;
 renderWx(DATA.weather)}

/* ---------- 버튼·드래그 넘김 패널 ---------- */
var LIST={news:[],impact:[],nvd:[],psirt:[],kisa:[],events:[]};
var PER={news:4,impact:3,nvd:3,psirt:3,kisa:2,events:2};
var MAXP={news:5,impact:5,nvd:7,psirt:2,kisa:6,events:8};
var PAGE={news:0,impact:0,nvd:0,psirt:0,kisa:0,events:0};
var EMPTY={
 news:'<div class="empty">뉴스 데이터 없음</div>',
 impact:'<div class="empty">최근 기간에 취급 솔루션에 영향을 주는 취약점이 확인되지 않았습니다.<br><span style="font-size:16px">국내 솔루션 자체 취약점은 공개 DB에 거의 올라오지 않으니, 제조사 공지도 함께 확인하세요.</span></div>',
 nvd:'<div class="empty">최근 기간에 기준을 넘는 신규 CVE 없음</div>',
 psirt:'<div class="empty">Cisco 권고 데이터 없음</div>',
 kisa:'<div class="empty">KISA 보안공지를 불러오지 못했습니다</div>',
 events:'<div class="empty">표시할 국내 보안 행사가 없습니다</div>'};
var SUPPRESS=0;
function evHtml(e){
 var ts=todayStr(),tn=dnum(ts),t=esc(e.type||'행사');
 if(e.kind=='board'){
  var info=[],bdt='공고',bcl=' nw';
  if(e.apply_end){var df=dnum(e.apply_end)-tn;info.push('신청 ~'+md(e.apply_end));if(df>=0){bdt='D-'+df;bcl=df<=3?' hot':(df<=7?' soon':'')}}
  if(e.event_date)info.push('일정 '+md(e.event_date)+(e.event_end&&e.event_end!=e.event_date?'~'+md(e.event_end):''));
  if(!info.length)info.push((e.posted?esc(e.posted)+' 게시':'게시일 미확인')+' · 일정은 원문에서 확인');
  return A('ev',e.link,'<div class="evm"><div class="evl"><span class="tg tgS">'+esc(e.site)+'</span>'+(e.sec?'<span class="tg tgE">보안</span>':'')+'<span class="tg tgN">'+t+'</span></div><div class="tt2">'+esc(e.title)+'</div><div class="pl">'+info.join(' · ')+'</div></div><span class="bd'+bcl+'">'+bdt+'</span>')}
 var sd=dnum(e.date),ed=dnum(e.end),bd,bc='';
 if(tn>=sd&&tn<=ed){bd=(sd==ed)?'오늘':'진행중';bc=' hot'}
 else{var df2=sd-tn;bd='D-'+df2;if(df2<=7)bc=' soon'}
 var dtx=md(e.date)+(e.end!=e.date?' ~ '+md(e.end):'')+(e.time?' '+esc(e.time):'');
 var tag=(e.kind=='bexco')?'<span class="tg tgE">벡스코</span><span class="tg tgN">'+t+'</span>':'<span class="tg tgN">'+t+'</span>';
 var pl=(e.place?esc(e.place):'')+(e.apply_end?(e.place?' · ':'')+'신청 ~'+md(e.apply_end):'');
 return A('ev',e.link,'<div class="evm"><div class="evl"><span class="dt">'+dtx+'</span>'+tag+'</div><div class="tt2">'+esc(e.title)+'</div>'+(pl?'<div class="pl">'+pl+'</div>':'')+'</div><span class="bd'+bc+'">'+bd+'</span>')}
function impHtml(v){
 var url=v.cve?NVD+v.cve:(v.link||'');
 var left=v.cve?'<div class="cve">'+esc(v.cve)+'</div>':'<div class="cve" style="font-size:19px;color:#9FB4CE">Cisco 권고</div>';
 var chip=v.tag=='솔루션'?'<span class="tag our">'+esc(v.label)+'</span>':'<span class="tag rel">'+esc(v.label)+'</span>';
 var d=v.ts?new Date(v.ts*1000):null,dd=d?pad(d.getMonth()+1)+'/'+pad(d.getDate()):'';
 var right;
 if(v.exploited)right='<div class="due">악용 중</div>';
 else if(v.score)right='<div style="text-align:right"><span class="scb '+(v.score>=9?'sc9':'sc7')+'">'+v.score+'</span></div>';
 else if(v.sev)right='<div style="text-align:right"><span class="atk '+(v.sev=='치명'||v.sev=='높음'?'l1':'l3')+'" style="margin:0">'+esc(v.sev)+'</span></div>';
 else right='<div class="due" style="color:#7C93B2">'+dd+'</div>';
 return A('kev',url,left+'<div><div class="a">'+chip+(v.ransom?'<span class="tag rw">랜섬웨어</span>':'')+'<span class="atk l'+(v.lvl||3)+'">'+esc(v.atk)+'</span>'+esc(v.title)+'</div><div class="b">'+esc(dd)+' · '+esc(v.eff)+' <span class="sol">'+(v.tag=='솔루션'?'→ ':'· 대응 제안: ')+esc(v.sol)+'</span></div></div>'+right)}
var RENDER={
 news:function(n){return A('row',n.link,'<span class="src">'+esc(n.src)+'</span><div class="t">'+esc(n.title)+'</div><span class="ago">'+ago(n.ts)+'</span>')},
 impact:impHtml,
 nvd:function(n){var dd=new Date((n.ts||0)*1000);
  return A('nv',NVD+n.cve,'<div class="nv1"><b class="'+(n.score>=9?'sc9':'sc7')+'">'+n.score+'</b><span class="atk l'+(n.lvl||3)+'">'+esc(n.atk)+'</span><span class="nvc">'+esc(n.cve)+'</span><span class="nvd2">'+(n.ts?pad(dd.getMonth()+1)+'/'+pad(dd.getDate())+' '+pad(dd.getHours())+':'+pad(dd.getMinutes())+' 공개':'')+'</span></div><div class="nv2">'+esc(n.cat)+' · '+esc(n.eff)+(n.prod?' · '+esc(n.prod):'')+'</div>')},
 psirt:function(p){return A('mini',p.link,'<span class="atk l'+(p.lvl||3)+'">'+esc(p.atk)+'</span>'+(p.sev?'<span class="atk '+(p.sev=='치명'||p.sev=='높음'?'l1':'l3')+'">'+esc(p.sev)+'</span>':'')+'<span style="font-size:18px;color:#C7D6EA">'+esc(p.eff)+'</span><div style="font-size:15px;line-height:20px;color:#7C93B2;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">'+esc(p.title)+' · '+ago(p.ts)+'</div>')},
 kisa:function(k){return A('mini',k.link,'<div class="kt">'+esc(k.title)+'</div><div class="ks">'+(k.date?esc(k.date)+' · ':'')+'KISA 보안공지</div>')},
 events:evHtml
};
function pages(name){return Math.max(1,Math.min(MAXP[name],Math.ceil(LIST[name].length/PER[name])))}
function paint(name){
 var n=pages(name);if(PAGE[name]>=n)PAGE[name]=0;
 var s=PAGE[name]*PER[name],items=LIST[name].slice(s,s+PER[name]),h='',i;
 for(i=0;i<items.length;i++)h+=RENDER[name](items[i]);
 $(name).innerHTML=h||EMPTY[name];
 var dd='';if(n>1){dd=(PAGE[name]+1)+' / '+n}
 $('d-'+name).textContent=dd}
function nav(name,dir){
 var n=pages(name);if(n<2)return;
 PAGE[name]=(PAGE[name]+dir+n)%n;
 var el=$(name);el.className='fade out';
 setTimeout(function(){paint(name);el.className='fade'},220)}
function bindSwipe(id,fn){
 var el=$(id),sx=0,sy=0,drag=false;
 el.addEventListener('pointerdown',function(e){sx=e.clientX;sy=e.clientY;drag=true});
 el.addEventListener('pointerup',function(e){
  if(!drag)return;drag=false;
  var dx=e.clientX-sx,dy=e.clientY-sy;
  if(Math.abs(dx)>60&&Math.abs(dx)>Math.abs(dy)*1.5){SUPPRESS=Date.now()+400;fn(dx<0?1:-1)}});
 el.addEventListener('click',function(e){if(Date.now()<SUPPRESS){e.preventDefault();e.stopPropagation()}},true)}
['news','impact','nvd','psirt','kisa','events'].forEach(function(n){
 bindSwipe(n,function(d){nav(n,d)});
 if(AUTO[n]>0)setInterval(function(){nav(n,1)},AUTO[n]*1000)});
bindSwipe('wx',wxnav);
if(AUTO.wx>0)setInterval(function(){wxnav(1)},AUTO.wx*1000);

/* ---------- 상태 바: 사이버위기 경보 단계 + 신규 고위험 건수 ---------- */
function countTo(el,to){
 to=+to||0;
 var cur=el.getAttribute('data-v'),from=cur==null?0:+cur;
 if(cur==String(to))return;
 el.setAttribute('data-v',to);
 var step=0,steps=16;clearInterval(el._t);
 el._t=setInterval(function(){step++;el.textContent=Math.round(from+(to-from)*step/steps);if(step>=steps){clearInterval(el._t);el.textContent=to}},35)}
function renderStatus(d){
 var al=d.alert||{},st=d.stats||{};
 var map={'관심':0,'주의':1,'경계':2,'심각':3},lv=map[al.level];
 $('chip').className='chip '+(lv==null?'lvx':'lv'+lv);
 var small=al.ok?(al.date?al.date.slice(5).replace('-','/')+' 공지':'KISA'):'확인 필요';
 var inner='사이버위기 경보<b>'+esc(al.level||'-')+'</b><small>'+esc(small)+'</small>';
 $('chip').innerHTML=/^https?:\/\//i.test(al.link||'')?'<a class="lk" href="'+esc(al.link)+'" target="_blank" rel="noopener">'+inner+'</a>':inner;
 countTo($('c1'),st.hi2)}

/* ---------- 하단 티커 ---------- */
var TK_LAST='';
function setTicker(html){
 if(html==TK_LAST)return;TK_LAST=html;
 var tk=$('tk');tk.style.animation='none';tk.innerHTML=html;
 var uw=tk.offsetWidth||1,mw=$('tkmask').offsetWidth||900;
 var n=Math.max(1,Math.ceil(mw/uw)),blk='',i;
 for(i=0;i<n;i++)blk+=html;
 tk.innerHTML=blk+blk;
 var bw=tk.offsetWidth/2;
 tk.style.animation='tkscroll '+Math.max(20,Math.round(bw/70))+'s linear infinite'}
function buildTicker(d){
 var u=[],nw=(d.news||[]).slice(0,8),im=(d.impact||[]).slice(0,5),ks=(d.kisa||[]).slice(0,3),ts=todayStr(),i;
 var ev=(d.events||[]).filter(function(e){return (e.kind=='event'||e.kind=='bexco')&&e.end>=ts}).slice(0,2);
 for(i=0;i<nw.length;i++){
  u.push('<span class="ti"><b class="tg2 tgN">뉴스</b>'+esc(nw[i].title)+'</span>');
  if(im[i])u.push('<span class="ti"><b class="tg2 tgC">영향</b>'+esc(im[i].cve||im[i].label)+' '+esc(im[i].atk)+' · '+esc(im[i].title)+'</span>');
  if(ks[i])u.push('<span class="ti"><b class="tg2 tgK">보안공지</b>'+esc(ks[i].title)+'</span>')}
 for(i=0;i<ev.length;i++)u.push('<span class="ti"><b class="tg2 tgE">행사</b>'+md(ev[i].date)+' '+esc(ev[i].title)+'</span>');
 if(!u.length)u.push('<span class="ti">데이터를 불러오는 중입니다</span>');
 setTicker(u.join(''))}

function render(d){
 safe(function(){renderWx(d.weather)});
 LIST.news=(d.news||[]).slice(0,20);
 LIST.impact=(d.impact||[]).slice(0,15);
 LIST.nvd=(d.nvd||[]).slice(0,20);
 LIST.psirt=(d.psirt||[]).slice(0,6);
 LIST.kisa=(d.kisa||[]).slice(0,12);
 LIST.events=d.events||[];
 var lg=(d.ev_log||[]).join(' · ');
 EMPTY.events='<div class="empty">표시할 국내 보안 행사가 없습니다.<br><span style="font-size:15px;color:#7C93B2">수집 결과: '+esc(lg||'기록 없음')+'</span></div>';
 ['news','impact','nvd','psirt','kisa','events'].forEach(function(n){safe(function(){paint(n)})});
 safe(function(){renderStatus(d)});
 safe(function(){buildTicker(d)});
 tick()}

function load(){
 var x=new XMLHttpRequest();x.open('GET','data.json?'+Date.now(),true);
 x.onload=function(){
  try{DATA=JSON.parse(x.responseText)}catch(e){if(window.console)console.log('data.json error',e);return}
  try{render(DATA)}catch(e){if(window.console)console.log('render error',e)}};
 x.send()}
load();setInterval(load,60000);setInterval(tick,1000);tick();
setTimeout(function(){location.reload()},6*3600*1000); /* 6시간마다 전체 새로고침 (TV 브라우저 멈춤 방지) */
</script>
</body>
</html>
"""

if __name__ == "__main__":
    main()
