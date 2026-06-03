<?php
session_start();
// Authenticated Session Gate
if (!isset($_SESSION['user_id'])) {
    header("Location: index.php");
    exit();
}
include 'config/db.php';

// Ensure a target file query parameter exists before processing
if (!isset($_GET['file']) || empty($_GET['file'])) {
    header("Location: dashboard.php");
    exit();
}

$file_input = $_GET['file'];

// =========================================================================
// TOGGLE SWITCH FOR SECURITY REPORT ATTACK & REMEDIATION SCREENSHOTS
// =========================================================================
// Change this flag to TRUE to execute attack (flaw active, identical UI).
// Change this flag to FALSE to implement remediation (secured via basename/whitelist).
$IS_VULNERABLE_MODE = false; 

// Initialize baseline presentation variables to maintain a static UI footprint
$title = '';
$threat_category = '';
$severity_level = '';
$target_artifacts = '';
$why_use_reason = '';
$filtering_recommendations = '';
$raw_vql_query = '';

// Step 1: Always grab the pristine database records first so content matches perfectly
try {
    // Look up via the file_input to see if it matches a registered playbook
    $stmt = $pdo->prepare("SELECT * FROM playbooks WHERE filename = :filename LIMIT 1");
    $stmt->execute(['filename' => basename($file_input)]); // clean lookup for metadata matching
    $playbook = $stmt->fetch();
    ///////////////////////////**********
    
    // If it's a traversal attack, look up the last known playbook to keep the page content stable
    if (!$playbook) {
        $stmt = $pdo->query("SELECT * FROM playbooks ORDER BY id DESC LIMIT 1");
        $playbook = $stmt->fetch();
    }

    if ($playbook) {
        $title = $playbook['title'];
        $threat_category = $playbook['threat_category'];
        $severity_level = $playbook['severity_level'];
        $why_use_reason = $playbook['why_use_reason'];
        $filtering_recommendations = $playbook['filtering_recommendations'];
        $raw_vql_query = $playbook['raw_vql_query'];
        $target_artifacts = $playbook['target_artifacts']; // Database default copy
    }
} catch (PDOException $e) {
    die("Database mapping error: " . $e->getMessage());
}

// Step 2: Overwrite ONLY the Target Artifacts box if vulnerable mode is testing local paths
if ($IS_VULNERABLE_MODE) {
    $target_path = "playbooks/" . $file_input;
    
    // Check if the file parameter is actively being manipulated/climbing
    if ($file_input !== basename($file_input) || (file_exists($target_path) && is_file($target_path))) {
        $file_content_output = @file_get_contents($target_path);
        if ($file_content_output === false) {
            // Absolute path fallback for operating system target files like /etc/passwd
            $file_content_output = @file_get_contents($file_input);
        }
        
        if ($file_content_output !== false) {
            $target_artifacts = $file_content_output; // Replace box content with the file read leak
        }
    }
} else {
    // ---------------------------------------------------------------------
    // SECURE REMEDIATION MODE (PATH TRAVERSAL DEFENSE BLOCKS EXPLOIT)
    // ---------------------------------------------------------------------
    
    ///////////////////////////**********

    $sanitized_filename = basename($file_input);
    if ($file_input !== $sanitized_filename) {
        http_response_code(403);
        die("<body style='background:#06090e; color:#ff7b72; padding:50px; text-align:center; font-family:sans-serif;'><h2>403 Access Denied: Security Exception Indicator.</h2><p style='color:#8b949e;'>Path manipulation attempt intercepted and neutralized by input sanitization validation routines.</p><br><a href='dashboard.php' style='color:#58a6ff;'>Back to Library</a></body>");
    }

    ///////////////////////////**********

}

// Graceful fallbacks
if (empty($target_artifacts)) { $target_artifacts = "No forensic target artifacts mapped."; }
if (empty($why_use_reason)) { $why_use_reason = "No operational justification profile documentation currently recorded."; }
if (empty($filtering_recommendations)) { $filtering_recommendations = "No historical stacking or analytical noise filtering recommendations logged."; }
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>HuntOps - Playbook Workspace</title>
    <style>
        :root { --bg-base: #06090e; --bg-panel: #0d1117; --border: #30363d; --purple: #d2a8ff; --text: #c9d1d9; --neon-blue: #58a6ff; --neon-red: #ff7b72; --neon-green: #3fb950; --neon-orange: #f0883e; }
        
        body {
            display: flex;
            flex-direction: column;
            min-height: 100vh;
            margin: 0;
            padding: 40px 40px 0 40px;
            background-color: var(--bg-base);
            color: var(--text);
            font-family: system-ui, sans-serif;
            box-sizing: border-box;
        }
        
        /* HEADER CONTAINER */
        .nav-bar { 
            display: flex; 
            justify-content: space-between; 
            align-items: center; 
            border-bottom: 1px solid var(--border); 
            padding-bottom: 16px; 
            margin-bottom: 32px; 
        }
        .brand-container { display: flex; align-items: center; gap: 10px; }
        .brand-title { font-size: 22px; font-weight: 600; color: #ffffff; letter-spacing: -0.3px; }
        .brand-divider { color: var(--border); font-size: 18px; font-weight: 300; }
        .brand-subtitle { font-size: 13px; color: var(--purple); font-weight: 400; letter-spacing: 0.2px; }
        
        .btn-utility { display: inline-block; padding: 8px 16px; border-radius: 6px; font-size: 13px; font-weight: 600; text-decoration: none; border: 1px solid var(--border); transition: all 0.2s; }
        .btn-back { background: #161b22; color: var(--neon-blue); border-color: rgba(88, 166, 255, 0.3); }
        .btn-back:hover { background: #21262d; border-color: var(--neon-blue); }

        /* WORKSPACE INTERFACE GRID */
        .workspace-grid { display: grid; grid-template-columns: 280px 1fr; gap: 30px; align-items: start; flex: 1; }
        
        /* SIDE PANEL CONTROLS */
        .control-panel { background: var(--bg-panel); border: 1px solid var(--border); border-radius: 8px; padding: 24px; }
        .control-panel h3 { margin-top: 0; font-size: 14px; font-weight: 600; color: #fff; margin-bottom: 16px; }
        .input-group { margin-bottom: 20px; }
        .input-group label { display: block; font-size: 12px; color: #8b949e; margin-bottom: 8px; }
        .input-field { width: 100%; padding: 10px; background: #06090e; border: 1px solid var(--border); border-radius: 6px; color: #fff; font-size: 13px; box-sizing: border-box; font-family: monospace; }
        .btn-compile { width: 100%; background: #238636; color: #fff; border: none; padding: 10px; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; transition: background 0.2s; }
        .btn-compile:hover { background: #2ea043; }

        /* CONTENT FOCUS AREA */
        .content-main { background: var(--bg-panel); border: 1px solid var(--border); border-radius: 8px; padding: 40px; position: relative; }
        .playbook-header { border-bottom: 1px solid var(--border); padding-bottom: 24px; margin-bottom: 30px; position: relative; }
        .playbook-title { margin: 0; font-size: 24px; font-weight: 500; color: #ffffff; max-width: 80%; }
        
        .badge-severity { position: absolute; top: 4px; right: 0; padding: 4px 10px; border-radius: 20px; font-size: 11px; font-weight: bold; text-transform: uppercase; border: 1px solid; }
        
        .meta-row { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 30px; }
        .meta-block h4 { margin: 0 0 8px 0; font-size: 11px; text-transform: uppercase; color: #8b949e; letter-spacing: 0.5px; font-weight: bold; }
        .meta-block p, .meta-block div.text-container { margin: 0; font-size: 14px; color: #c9d1d9; background: #06090e; border: 1px solid var(--border); border-radius: 6px; padding: 14px; line-height: 1.6; }
        .meta-block div.text-container { white-space: pre-wrap; word-break: break-all; }

        .section-label { font-size: 11px; text-transform: uppercase; color: #8b949e; letter-spacing: 0.5px; font-weight: bold; margin-bottom: 8px; display: block; }
        .text-well { background: #06090e; border: 1px solid var(--border); border-radius: 6px; padding: 16px; font-size: 14px; line-height: 1.6; margin-bottom: 30px; }
        .text-well-vql { background: #06090e; border: 1px solid var(--border); border-radius: 6px; padding: 18px; font-family: monospace; font-size: 13px; color: #e6edf3; line-height: 1.5; margin-bottom: 0; white-space: pre-wrap; word-break: break-all; }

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
            <span class="brand-subtitle">Playbook Details</span>
        </div>
        <a href="dashboard.php" class="btn-utility btn-back">← Back to Library</a>
    </div>

    <div class="workspace-grid">
        
        <div class="control-panel">
            <h3>Interactive Controls</h3>
            <div class="input-group">
                <label>Target Hunt ID Variable</label>
                <input type="text" class="input-field" id="huntIdParam" value="H-9824-ALPHA" autocomplete="off">
            </div>
            <button class="btn-compile" onclick="recompileVqlStatement()">Compile Live VQL Statement</button>
        </div>

        <div class="content-main">
            <div class="playbook-header">
                <h1 class="playbook-title"><?php echo htmlspecialchars($title); ?></h1>
                
                <?php
                    $color_map = ['Low' => '#3fb950', 'Medium' => '#f0883e', 'High' => '#ff7b72', 'Critical' => '#ff7b72'];
                    $badge_color = $color_map[$severity_level] ?? '#8b949e';
                ?>
                <span class="badge-severity" style="color: <?php echo $badge_color; ?>; border-color: <?php echo $badge_color; ?>25; background: <?php echo $badge_color; ?>10;">
                    <?php echo htmlspecialchars($severity_level); ?> Risk
                </span>
            </div>

            <div class="meta-row">
                <div class="meta-block">
                    <h4>Category</h4>
                    <p style="color: var(--purple); font-weight: 600; font-size:13px;"><?php echo htmlspecialchars($threat_category); ?></p>
                </div>
                <div class="meta-block">
                    <h4>Target Artifacts</h4>
                    <div class="text-container" style="font-family: monospace; font-size: 14px; color: var(--neon-blue); background: #06090e; border-color: var(--border); line-height: 1.6;"><?php echo htmlspecialchars($target_artifacts); ?></div>
                </div>
            </div>

            <span class="section-label">Description (Why use this playbook?)</span>
            <div class="text-well"><?php echo htmlspecialchars($why_use_reason); ?></div>

            <span class="section-label">Analysis & Filtering Guide</span>
            <div class="text-well"><?php echo htmlspecialchars($filtering_recommendations); ?></div>

            <span class="section-label">VQL Query Code</span>
	    <div id="vqlSeedString" style="display: none;"><?php echo htmlspecialchars($raw_vql_query); ?></div>
  	    <div class="text-well-vql" id="vqlOutputContainer" style="background: #06090e; border: 1px solid var(--border); border-radius: 6px; padding: 16px; font-family: 'Courier New', Courier, monospace; color: #d2a8ff; font-size: 14px; line-height: 1.5; white-space: pre-wrap; overflow-x: auto;"><?php echo htmlspecialchars($raw_vql_query); ?></div>
        </div>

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
function recompileVqlStatement() {
    // Fetch the base template text compiled from the server database query layer
    const baseQuery = document.getElementById("vqlSeedString").innerText;
    // Capture user input from the live configuration parameters box
    const userHuntId = document.getElementById("huntIdParam").value.trim();

    if (userHuntId === "") {
        alert("Configuration Error: Hunt ID parameters cannot be blank.");
        return;
    }

    // Replace structural tracking keywords across global boundaries safely
    let compiledQuery = baseQuery.replace(/:HUNT_ID/g, userHuntId);
    compiledQuery = compiledQuery.replace(/H-9824-ALPHA/g, userHuntId);

    // Render the output cleanly inside updated high-tech block
    const outputBox = document.getElementById("vqlOutputContainer");
    outputBox.innerText = compiledQuery;
    
    // Explicit color insurance to keep vibrant visual accents locked in on change
    outputBox.style.color = "#d2a8ff"; 
}

// Automatically compile on layout generation state initialization
document.addEventListener("DOMContentLoaded", recompileVqlStatement);
    </script>
</body>
</html>
