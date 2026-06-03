<?php
session_start();
if (!isset($_SESSION['user_id'])) {
    header("Location: index.php");
    exit();
}
include 'config/db.php';

try {
    // Force a clean fetch query targeting the exact columns verified in MySQL database
    $stmt = $pdo->query('SELECT title, filename, threat_category, severity_level FROM playbooks ORDER BY id ASC');
    $playbooks = $stmt->fetchAll();
} catch (PDOException $e) {
    die("Database fetch loop error: " . htmlspecialchars($e->getMessage()));
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>HuntOps - Threat Hunting Library</title>
    <style>
        :root {
            --bg-base: #06090e;
            --bg-panel: #0d1117;
            --border-glow: #30363d;
            --neon-blue: #58a6ff;
            --neon-orange: #f0883e;
            --neon-red: #ff7b72;
            --text-primary: #e6edf3;
            --text-secondary: #8b949e;
        }
        
        body {
            display: flex;
            flex-direction: column;
            min-height: 100vh;
            margin: 0;
            padding: 40px 40px 0 40px;
            background-color: var(--bg-base);
            color: var(--text-primary);
            font-family: 'Segoe UI', system-ui, sans-serif;
            box-sizing: border-box;
        }
        
        /* NAVIGATION HEADER CONTAINER */
        .nav-bar { 
            display: flex; 
            justify-content: space-between; 
            align-items: center; 
            border-bottom: 1px solid var(--border-glow); 
            padding-bottom: 16px; 
            margin-bottom: 32px; 
        }
        .brand-container { display: flex; align-items: center; gap: 10px; }
        .brand-title { font-size: 22px; font-weight: 600; color: #ffffff; letter-spacing: -0.3px; }
        .brand-divider { color: var(--border-glow); font-size: 18px; font-weight: 300; }
        .brand-subtitle { font-size: 13px; color: var(--text-secondary); font-weight: 400; letter-spacing: 0.2px; }
        
        .session-info { display: flex; align-items: center; gap: 20px; }
        .operator-profile { display: flex; align-items: center; gap: 8px; background: #161b22; border: 1px solid var(--border-glow); padding: 6px 14px; border-radius: 6px; font-size: 13px; }
        .operator-label { color: var(--text-secondary); }
        .operator-name { color: var(--neon-blue); font-weight: 600; }
        .role-badge { font-size: 10px; font-weight: 800; background: rgba(88, 166, 255, 0.1); color: var(--neon-blue); border: 1px solid rgba(88, 166, 255, 0.2); padding: 2px 6px; border-radius: 4px; }
        
        .nav-actions { display: flex; gap: 8px; }
        .btn-utility { display: inline-block; padding: 6px 14px; border-radius: 6px; font-size: 12px; font-weight: 600; text-decoration: none; border: 1px solid var(--border-glow); transition: all 0.2s; }
        .btn-admin-nav { background: #21262d; color: var(--neon-orange); border-color: rgba(240, 136, 62, 0.3); }
        .btn-admin-nav:hover { background: #30363d; border-color: var(--neon-orange); }
        .btn-logout { background: #21262d; color: var(--neon-red); border-color: rgba(255, 123, 114, 0.3); }
        .btn-logout:hover { background: #b62323; color: #fff; border-color: #b62323; }

        /* FILTER WRAPPER MATRICES */
        .filter-wrapper { background: #101520; border: 1px solid var(--border-glow); padding: 16px 24px; border-radius: 8px; margin-bottom: 30px; display: flex; flex-direction: column; gap: 16px; }
        .filter-row { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }
        .filter-label { font-size: 12px; font-weight: bold; text-transform: uppercase; color: var(--text-secondary); letter-spacing: 0.5px; width: 160px; display: inline-block; }
        
        .btn-filter { background: #161b22; border: 1px solid var(--border-glow); color: var(--text-primary); padding: 8px 16px; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; transition: all 0.2s; }
        .btn-filter:hover { border-color: var(--neon-blue); background: #21262d; }
        .btn-filter.active { background: #1f6feb; border-color: #388bfd; color: #fff; box-shadow: 0 0 10px rgba(31, 111, 235, 0.3); }

        .select-filter { background: #161b22; border: 1px solid var(--border-glow); color: var(--text-primary); padding: 8px 16px; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; outline: none; min-width: 180px; transition: border-color 0.2s; }
        .select-filter:hover { border-color: var(--neon-blue); }

        /* PLAYBOOK CARDS CONTAINER */
        .grid-layout { display: grid; grid-template-columns: repeat(auto-fill, minmax(400px, 1fr)); gap: 24px; flex: 1; }
        .playbook-card { background-color: var(--bg-panel); border: 1px solid var(--border-glow); border-radius: 8px; padding: 24px; display: flex; flex-direction: column; justify-content: space-between; position: relative; min-height: 200px; box-sizing: border-box; }
        .playbook-card:hover { border-color: var(--neon-blue); box-shadow: 0 0 15px rgba(88, 166, 255, 0.1); }
        .category-tag { font-size: 11px; text-transform: uppercase; letter-spacing: 1px; font-weight: bold; color: var(--neon-orange); margin-bottom: 6px; display: block; }
        .playbook-title { font-size: 19px; color: #fff; margin: 0 0 12px 0; font-weight: 500; padding-right: 80px; line-height: 1.4; }
        .severity-badge { position: absolute; top: 24px; right: 24px; font-size: 10px; font-weight: bold; padding: 3px 8px; border-radius: 4px; background: rgba(248,81,73,0.1); color: var(--neon-red); border: 1px solid rgba(248,81,73,0.2); }
        
        .button-wrapper { width: 100%; display: flex; justify-content: center; align-items: center; margin-top: auto; padding-top: 18px; box-sizing: border-box; }
        .btn-interact { display: inline-block; width: 100%; text-align: center; background-color: #1f6feb; color: #fff; padding: 12px 20px; border-radius: 6px; text-decoration: none; font-weight: bold; font-size: 13px; transition: background 0.2s; box-sizing: border-box; margin: 0 auto; }
        .btn-interact:hover { background-color: #388bfd; }

        /* EDGE-TO-EDGE CLEAN ALIGNED FOOTER */
        .system-footer {
            margin-top: 60px;
            margin-left: -40px;  
            margin-right: -40px; 
            background-color: #0d1117;
            border-top: 1px solid #30363d;
            padding: 30px 40px 20px 40px; 
            box-sizing: border-box;
        }
        .footer-grid {
            display: grid;
            grid-template-columns: 1fr 1fr; 
            gap: 60px;
            margin-bottom: 25px;
            box-sizing: border-box;
        }
        .footer-column h3 {
            color: #ffffff;
            font-size: 13px;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            margin-top: 0;
            margin-bottom: 12px;
            text-align: left;
        }
        .footer-column p {
            color: #8b949e;
            font-size: 13px;
            line-height: 1.5;
            margin: 0;
            text-align: left;
        }
        .footer-bottom {
            border-top: 1px solid #21262d;
            padding-top: 15px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-size: 12px;
            color: #7d8590;
            box-sizing: border-box;
        }
    </style>
</head>
<body>

    <div class="nav-bar">
        <div class="brand-container">
            <span class="brand-title">HuntOps</span>
            <span class="brand-divider">|</span>
            <span class="brand-subtitle">Threat Hunting Library</span>
        </div>
        <div class="session-info">
            <div class="operator-profile">
                <span class="operator-label">Operator:</span>
                <span class="operator-name"><?php echo htmlspecialchars($_SESSION['username'] ?? 'Analyst'); ?></span>
                <span class="role-badge"><?php echo strtoupper(htmlspecialchars($_SESSION['role'] ?? 'analyst')); ?></span>
            </div>
            <div class="nav-actions">
                <?php if (isset($_SESSION['role']) && $_SESSION['role'] === 'admin'): ?>
                    <a href="admin.php" class="btn-utility btn-admin-nav">Admin Settings</a>
                <?php endif; ?>
                <a href="logout.php" class="btn-utility btn-logout">Logout</a>
            </div>
        </div>
    </div>

    <div class="filter-wrapper">
        <div class="filter-row">
            <span class="filter-label">Filter Threat Domain:</span>
            <button class="btn-filter active" data-category="all">All Categories</button>
            <?php
            try {
                $catStmt = $pdo->query('SELECT DISTINCT threat_category FROM playbooks WHERE threat_category IS NOT NULL ORDER BY threat_category ASC');
                $existingCategories = $catStmt->fetchAll(PDO::FETCH_COLUMN);
                foreach ($existingCategories as $category) {
                    echo '<button class="btn-filter" data-category="' . htmlspecialchars($category) . '">' . htmlspecialchars($category) . '</button>';
                }
            } catch (PDOException $e) {
                echo '<button class="btn-filter" data-category="Persistence">Persistence</button>';
            }
            ?>
        </div>
        
        <div class="filter-row">
            <span class="filter-label">Filter Severity Level:</span>
            <select class="select-filter" id="severityDropdown">
                <option value="all">Show All Severities</option>
                <option value="Low">Low Severity</option>
                <option value="Medium">Medium Severity</option>
                <option value="High">High Severity</option>
                <option value="Critical">Critical Severity</option>
            </select>
        </div>
    </div>

    <div class="grid-layout" id="playbookGrid">
        <?php if (count($playbooks) > 0): ?>
            <?php foreach ($playbooks as $book): ?>
            <div class="playbook-card" 
                 data-category="<?php echo htmlspecialchars($book['threat_category']); ?>" 
                 data-severity="<?php echo htmlspecialchars($book['severity_level']); ?>">
                <div>
                    <span class="category-tag"><?php echo htmlspecialchars($book['threat_category']); ?></span>
                    <span class="severity-badge"><?php echo htmlspecialchars($book['severity_level']); ?></span>
                    <h3 class="playbook-title"><?php echo htmlspecialchars($book['title']); ?></h3>
                </div>
                <div class="button-wrapper">
                    <a class="btn-interact" href="view_playbook.php?file=<?php echo urlencode($book['filename']); ?>">Open Playbook</a>
                </div>
            </div>
            <?php endforeach; ?>
        <?php else: ?>
            <p style="color: var(--neon-red); grid-column: 1 / -1;">Operational Error: No records fetched from database pipeline.</p>
        <?php endif; ?>
    </div>

    <footer class="system-footer">
        <div class="footer-grid">
            <div class="footer-column">
                <h3>About HuntOps</h3>
                <p>This platform is a centralized database repository built to manage and organize threat hunting playbooks.</p>
            </div>
            <div class="footer-column">
                <h3>What It Does</h3>
                <p>It generates structured queries written in Velociraptor Query Language (VQL) to hunt for threats on the Velociraptor endpoint platform. Every playbook is mapped to core tactical domains within the MITRE ATT&CK Framework, helping teams detect specific adversary techniques.</p>
            </div>
        </div>
        <div class="footer-bottom">
            <span>&copy; <?php echo date('Y'); ?> HuntOps Portal. All Rights Reserved.</span>
        </div>
    </footer>

    <script>
        document.addEventListener("DOMContentLoaded", function() {
            const domainButtons = document.querySelectorAll(".btn-filter");
            const severityDropdown = document.getElementById("severityDropdown");
            const playbookCards = document.querySelectorAll(".playbook-card");

            let activeCategory = "all";
            let activeSeverity = "all";

            function applyCombinedFilters() {
                playbookCards.forEach(card => {
                    const cardCategory = card.getAttribute("data-category");
                    const cardSeverity = card.getAttribute("data-severity");

                    const matchCategory = (activeCategory === "all" || cardCategory === activeCategory);
                    const matchSeverity = (activeSeverity === "all" || cardSeverity === activeSeverity);

                    if (matchCategory && matchSeverity) {
                        card.style.display = "flex";
                    } else {
                        card.style.display = "none";
                    }
                });
            }

            domainButtons.forEach(button => {
                button.addEventListener("click", function() {
                    domainButtons.forEach(btn => btn.classList.remove("active"));
                    this.classList.add("active");
                    activeCategory = this.getAttribute("data-category");
                    applyCombinedFilters();
                });
            });

            severityDropdown.addEventListener("change", function() {
                activeSeverity = this.value;
                applyCombinedFilters();
            });
        });
    </script>
</body>
</html>
