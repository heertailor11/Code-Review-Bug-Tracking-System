"""
analyzer.py  –  Rule-based bug detection, complexity analysis, and suggestion engine
Supports: Python, C++, Java, JavaScript
"""
import re
from typing import List, Dict


# ──────────────────────────────────────────────────────────────
#  BUG DETECTION
# ──────────────────────────────────────────────────────────────

PYTHON_RULES = [
    {
        "pattern": r"\bexcept\s*:",
        "bug_type": "Bare Exception Clause",
        "severity": "high",
        "description": "Bare `except:` catches all exceptions including SystemExit and KeyboardInterrupt, masking errors.",
        "suggestion": "Specify the exception type, e.g. `except ValueError:` or `except Exception as e:`."
    },
    {
        "pattern": r"==\s*True|==\s*False|==\s*None",
        "bug_type": "Identity Comparison",
        "severity": "medium",
        "description": "Using `==` to compare with True/False/None is discouraged.",
        "suggestion": "Use `is True`, `is False`, or `is None` for identity checks."
    },
    {
        "pattern": r"\bprint\s*\(",
        "bug_type": "Debug Print Statement",
        "severity": "low",
        "description": "print() found in code — may be a debug statement left behind.",
        "suggestion": "Remove debug prints or replace with proper logging (`import logging`)."
    },
    {
        "pattern": r"def\s+\w+\([^)]*\)\s*:\s*\n\s*pass",
        "bug_type": "Empty Function Body",
        "severity": "medium",
        "description": "Function defined with only `pass` — unimplemented stub.",
        "suggestion": "Implement the function or raise NotImplementedError."
    },
    {
        "pattern": r"import \*",
        "bug_type": "Wildcard Import",
        "severity": "medium",
        "description": "`import *` pollutes the namespace and makes it hard to trace where names come from.",
        "suggestion": "Import only what you need: `from module import specific_function`."
    },
    {
        "pattern": r"\beval\s*\(",
        "bug_type": "Use of eval()",
        "severity": "critical",
        "description": "`eval()` executes arbitrary code and is a major security vulnerability.",
        "suggestion": "Avoid eval(). Use ast.literal_eval() for safe expression evaluation."
    },
    {
        "pattern": r"\bexec\s*\(",
        "bug_type": "Use of exec()",
        "severity": "critical",
        "description": "`exec()` executes arbitrary code strings — severe security risk.",
        "suggestion": "Refactor to avoid exec(). Consider using a dispatch dictionary instead."
    },
    {
        "pattern": r"(?<![=!<>])=(?!=)\s*\[\s*\]\s*$",
        "bug_type": "Mutable Default Argument Risk",
        "severity": "low",
        "description": "Assigning mutable defaults at module level can cause shared-state bugs.",
        "suggestion": "Use None as default and initialise inside the function."
    },
    {
        "pattern": r"\bopen\s*\([^)]+\)(?!\s*as\b)(?!\s*\.)",
        "bug_type": "File Not Closed (no context manager)",
        "severity": "high",
        "description": "File opened without `with` statement — may not be closed on error.",
        "suggestion": "Use `with open(...) as f:` to ensure the file is always closed."
    },
    {
        "pattern": r"time\.sleep\s*\(\s*[5-9]\d*|time\.sleep\s*\(\s*\d{2,}",
        "bug_type": "Long Sleep",
        "severity": "low",
        "description": "Long sleep detected — may indicate polling instead of event-driven logic.",
        "suggestion": "Consider using threading.Event or asyncio for non-blocking waits."
    },
]

CPP_RULES = [
    {
        "pattern": r"\bdelete\b(?!.*\[\])",
        "bug_type": "Possible Memory Leak (delete vs delete[])",
        "severity": "high",
        "description": "Using `delete` on array-allocated memory should use `delete[]`.",
        "suggestion": "Use `delete[]` for arrays allocated with `new[]`."
    },
    {
        "pattern": r"using namespace std\s*;",
        "bug_type": "Using Namespace std",
        "severity": "medium",
        "description": "`using namespace std` in global scope can cause name collisions.",
        "suggestion": "Qualify names explicitly, e.g. `std::cout`, or limit `using` to function scope."
    },
    {
        "pattern": r"\bgets\s*\(",
        "bug_type": "Unsafe gets() Function",
        "severity": "critical",
        "description": "`gets()` has no bounds checking and is removed in C11/C++14.",
        "suggestion": "Use `fgets()` or `std::getline()` instead."
    },
    {
        "pattern": r"\bstrcpy\s*\(",
        "bug_type": "Unsafe strcpy()",
        "severity": "high",
        "description": "`strcpy` can overflow the destination buffer.",
        "suggestion": "Use `strncpy()` or `std::string` assignments."
    },
    {
        "pattern": r"int main\s*\([^)]*\)\s*\{(?![\s\S]*return\s+0)",
        "bug_type": "Missing return 0 in main()",
        "severity": "low",
        "description": "main() should explicitly return 0 on success.",
        "suggestion": "Add `return 0;` at the end of main()."
    },
    {
        "pattern": r"\bnull\b(?!ptr)",
        "bug_type": "Use of NULL instead of nullptr",
        "severity": "low",
        "description": "Using `null` instead of C++11 `nullptr` for null pointers.",
        "suggestion": "Replace `NULL` with `nullptr` for type safety."
    },
]

JAVA_RULES = [
    {
        "pattern": r"catch\s*\(\s*Exception\s+\w+\s*\)\s*\{\s*\}",
        "bug_type": "Empty Catch Block",
        "severity": "high",
        "description": "Catching Exception silently — errors are swallowed.",
        "suggestion": "Log the exception or handle it appropriately. Never leave catch blocks empty."
    },
    {
        "pattern": r"\.equals\s*\(null\)",
        "bug_type": "Null Comparison via equals()",
        "severity": "medium",
        "description": "Calling `.equals(null)` is always false and wasteful.",
        "suggestion": "Use `== null` for null checks."
    },
    {
        "pattern": r"System\.out\.print",
        "bug_type": "Debug Print Statement",
        "severity": "low",
        "description": "System.out.print found — likely a debug statement.",
        "suggestion": "Use a logging framework (SLF4J, Log4j) instead."
    },
    {
        "pattern": r"\bnew\s+\w+\s*\(\s*\)\s*(?=;)(?!.*close)",
        "bug_type": "Resource Not Closed",
        "severity": "medium",
        "description": "Object created but may not be closed — potential resource leak.",
        "suggestion": "Use try-with-resources: `try (Resource r = new Resource()) {...}`"
    },
    {
        "pattern": r"==[^=]",
        "bug_type": "String Comparison with ==",
        "severity": "high",
        "description": "Using `==` to compare objects checks reference equality, not value.",
        "suggestion": "Use `.equals()` for String and object comparisons."
    },
]

JS_RULES = [
    {
        "pattern": r"\bvar\b",
        "bug_type": "Use of var",
        "severity": "medium",
        "description": "`var` has function scope and hoisting issues, leading to subtle bugs.",
        "suggestion": "Use `let` for mutable variables and `const` for constants."
    },
    {
        "pattern": r"==(?!=)",
        "bug_type": "Loose Equality (==)",
        "severity": "medium",
        "description": "Loose equality `==` performs type coercion and can produce unexpected results.",
        "suggestion": "Use strict equality `===` for reliable comparisons."
    },
    {
        "pattern": r"eval\s*\(",
        "bug_type": "Use of eval()",
        "severity": "critical",
        "description": "`eval()` executes arbitrary code — security vulnerability and performance issue.",
        "suggestion": "Avoid eval(). Use JSON.parse() for JSON data."
    },
    {
        "pattern": r"console\.log\s*\(",
        "bug_type": "Debug console.log",
        "severity": "low",
        "description": "console.log found — likely debug output left in production code.",
        "suggestion": "Remove or replace with a proper logging library."
    },
    {
        "pattern": r"document\.write\s*\(",
        "bug_type": "Use of document.write()",
        "severity": "high",
        "description": "`document.write()` can overwrite the entire page after load.",
        "suggestion": "Use DOM manipulation methods like `innerHTML` or `appendChild()`."
    },
    {
        "pattern": r"innerHTML\s*=(?!=)",
        "bug_type": "Unsafe innerHTML Assignment",
        "severity": "high",
        "description": "Direct innerHTML assignment can lead to XSS vulnerabilities.",
        "suggestion": "Use `textContent` for plain text, or sanitize HTML before assignment."
    },
]

LANGUAGE_RULES = {
    "python": PYTHON_RULES,
    "cpp": CPP_RULES,
    "java": JAVA_RULES,
    "javascript": JS_RULES,
}


def detect_bugs(code: str, language: str) -> List[Dict]:
    """Run rule-based bug detection and return a list of bug dicts."""
    rules = LANGUAGE_RULES.get(language.lower(), [])
    bugs = []
    lines = code.splitlines()

    for rule in rules:
        for i, line in enumerate(lines, start=1):
            if re.search(rule["pattern"], line):
                bugs.append({
                    "bug_type": rule["bug_type"],
                    "severity": rule["severity"],
                    "line_number": i,
                    "description": rule["description"],
                    "suggestion": rule["suggestion"],
                })
                break  # one report per rule per submission

    return bugs


# ──────────────────────────────────────────────────────────────
#  COMPLEXITY ANALYSIS
# ──────────────────────────────────────────────────────────────

def analyze_complexity(code: str, language: str) -> Dict:
    """
    Estimate time/space complexity by counting loop nesting depth
    and recursion patterns.
    """
    lines = code.splitlines()

    # Loop keywords per language
    loop_kw = {
        "python": [r"\bfor\b", r"\bwhile\b"],
        "cpp": [r"\bfor\b", r"\bwhile\b", r"\bdo\b"],
        "java": [r"\bfor\b", r"\bwhile\b", r"\bdo\b"],
        "javascript": [r"\bfor\b", r"\bwhile\b", r"\bdo\b"],
    }.get(language.lower(), [r"\bfor\b", r"\bwhile\b"])

    max_depth = 0
    current_depth = 0
    nested_count = 0
    recursion = False
    func_name = None

    # Try to find function name for recursion detection
    fn_patterns = {
        "python": r"def\s+(\w+)\s*\(",
        "cpp": r"\w[\w\s]*\s+(\w+)\s*\([^)]*\)\s*\{",
        "java": r"(?:public|private|protected|static)[\w\s]*\s+(\w+)\s*\([^)]*\)\s*\{",
        "javascript": r"function\s+(\w+)\s*\(",
    }
    fn_pat = fn_patterns.get(language.lower(), r"def\s+(\w+)\s*\(")
    m = re.search(fn_pat, code)
    if m:
        func_name = m.group(1)

    for line in lines:
        stripped = line.strip()
        is_loop = any(re.search(p, stripped) for p in loop_kw)
        if is_loop:
            current_depth += 1
            if current_depth > max_depth:
                max_depth = current_depth
            if current_depth > 1:
                nested_count += 1
        # Check if indentation decreased (rough depth tracking for Python)
        if language.lower() == "python":
            indent = len(line) - len(line.lstrip())
            if indent == 0 and current_depth > 0:
                current_depth = 0
        # Recursion
        if func_name and re.search(rf"\b{func_name}\s*\(", stripped):
            recursion = True

    # Determine Big-O
    if recursion and max_depth >= 2:
        time_complexity = "O(2^n)"
        explanation = "Recursive function with nested loops detected — exponential complexity."
    elif recursion:
        time_complexity = "O(n)"
        explanation = "Recursive function detected — likely linear or logarithmic complexity."
    elif max_depth == 0:
        time_complexity = "O(1)"
        explanation = "No loops detected — constant time complexity."
    elif max_depth == 1:
        time_complexity = "O(n)"
        explanation = "Single loop detected — linear time complexity."
    elif max_depth == 2:
        time_complexity = "O(n²)"
        explanation = "Nested loops (depth 2) detected — quadratic time complexity. Consider optimisation."
    elif max_depth == 3:
        time_complexity = "O(n³)"
        explanation = "Triple-nested loops detected — cubic complexity. Optimisation strongly recommended."
    else:
        time_complexity = f"O(n^{max_depth})"
        explanation = f"Loop depth {max_depth} detected — polynomial complexity. Refactor for performance."

    # Space complexity heuristics
    has_array = bool(re.search(r"\[\s*\]|\blist\b|\barray\b|\bvector\b|\bArrayList\b", code, re.I))
    space_complexity = "O(n)" if has_array else "O(1)"

    return {
        "time_complexity": time_complexity,
        "space_complexity": space_complexity,
        "explanation": explanation,
        "loop_depth": max_depth,
        "nested_count": nested_count,
    }


# ──────────────────────────────────────────────────────────────
#  CODE SUGGESTIONS
# ──────────────────────────────────────────────────────────────

GENERAL_SUGGESTIONS = [
    {
        "category": "best_practice",
        "title": "Add Docstrings / Comments",
        "condition": lambda code, lang: len([l for l in code.splitlines() if l.strip().startswith("#") or '"""' in l or "'''" in l]) < 2,
        "description": "Code lacks documentation. Add docstrings to functions and inline comments for complex logic.",
        "priority": "medium",
    },
    {
        "category": "style",
        "title": "Consistent Naming Convention",
        "condition": lambda code, lang: bool(re.search(r"[a-z][A-Z]", code)) and bool(re.search(r"[a-z]_[a-z]", code)),
        "description": "Mixed camelCase and snake_case naming detected. Use a consistent convention throughout.",
        "priority": "low",
    },
    {
        "category": "optimization",
        "title": "Consider List Comprehension",
        "condition": lambda code, lang: lang == "python" and bool(re.search(r"for .+ in .+:\s*\n\s*\w+\.append", code)),
        "description": "Loop with append detected — a list comprehension would be more Pythonic and faster.",
        "priority": "medium",
    },
    {
        "category": "security",
        "title": "Avoid Hardcoded Credentials",
        "condition": lambda code, lang: bool(re.search(r"password\s*=\s*['\"].+['\"]|api_key\s*=\s*['\"].+['\"]", code, re.I)),
        "description": "Hardcoded credentials detected. Use environment variables or a secrets manager.",
        "priority": "high",
    },
    {
        "category": "optimization",
        "title": "Use Early Return / Guard Clauses",
        "condition": lambda code, lang: code.count("if") > 4 and code.count("else") > 3,
        "description": "Deeply nested if/else detected. Consider guard clauses and early returns to flatten structure.",
        "priority": "medium",
    },
    {
        "category": "best_practice",
        "title": "Add Input Validation",
        "condition": lambda code, lang: bool(re.search(r"def\s+\w+\s*\([^)]+\)", code)) and not bool(re.search(r"isinstance|type\(|raise\s+ValueError|assert\b", code)),
        "description": "Functions accept parameters but no input validation is detected.",
        "priority": "medium",
    },
    {
        "category": "optimization",
        "title": "Use f-strings (Python)",
        "condition": lambda code, lang: lang == "python" and bool(re.search(r'%\s*\(|\.format\s*\(', code)),
        "description": "Old-style string formatting detected. f-strings are faster and more readable.",
        "priority": "low",
    },
]


def generate_suggestions(code: str, language: str, bugs: List[Dict]) -> List[Dict]:
    """Return improvement suggestions based on code content and detected bugs."""
    suggestions = []

    for sg in GENERAL_SUGGESTIONS:
        try:
            if sg["condition"](code, language):
                suggestions.append({
                    "category": sg["category"],
                    "title": sg["title"],
                    "description": sg["description"],
                    "priority": sg["priority"],
                })
        except Exception:
            pass

    # Bug-derived suggestions
    seen = set()
    for bug in bugs:
        if bug["severity"] in ("critical", "high") and bug["bug_type"] not in seen:
            seen.add(bug["bug_type"])
            suggestions.append({
                "category": "bug_fix",
                "title": f"Fix: {bug['bug_type']}",
                "description": bug["suggestion"],
                "priority": "high" if bug["severity"] == "critical" else "medium",
            })

    return suggestions


# ──────────────────────────────────────────────────────────────
#  MENTOR TIPS
# ──────────────────────────────────────────────────────────────

MENTOR_TIPS = {
    "Bare Exception Clause": "You've used bare `except:` multiple times. Always catch specific exceptions to avoid hiding real bugs.",
    "Debug Print Statement": "Leaving debug prints in code is a common habit. Set up a logging configuration at project start.",
    "Use of eval()": "eval() is dangerous. Study alternatives: ast.literal_eval for data, dispatch dicts for dynamic calls.",
    "Use of var": "Switching fully to `const` and `let` will eliminate a whole class of hoisting bugs in JavaScript.",
    "Loose Equality (==)": "Always use `===` in JavaScript. Make it a habit — it prevents type-coercion surprises.",
    "Empty Catch Block": "Empty catch blocks are silent bugs. Add at minimum a log statement so you know when exceptions occur.",
    "Unsafe innerHTML Assignment": "Treat every user-supplied string as hostile. Always sanitise before inserting into the DOM.",
    "Use of gets()": "gets() was removed from C11. Use fgets() — this protects against buffer overflow attacks.",
    "Wildcard Import": "Wildcard imports make code hard to read and maintain. Be explicit about what you import.",
    "File Not Closed (no context manager)": "Always use `with` for file operations. It guarantees closure even if an exception occurs.",
}

def get_mentor_tip(bug_type: str) -> str:
    return MENTOR_TIPS.get(bug_type, f"You've repeatedly encountered '{bug_type}'. Study this pattern and add it to your mental checklist before submitting code.")
