<?php
session_start();
// Authorization Privilege Guard: Restrict access solely to admin roles
if (!isset($_SESSION['user_id']) || $_SESSION['role'] !== 'admin') {
    http_response_code(403);
    die("<body style='background:#06090e; color:#ff7b72; padding:50px; text-align:center; font-family:sans-serif;'><h2>403 Access Denied: Requires Admin Privileges.</h2></body>");
}
///////////////////////////**********

include 'config/db.php';

$message = '';
$msg_color = '#3fb950';

// Persistent array to hold values if validation falls through (prevents input wiping)
$form_data = [
    'title' => '', 'filename' => '', 'threat_category' => 'Persistence', 
    'severity_level' => 'Low', 'target_artifacts' => '', 
    'why_use_reason' => '', 'filtering_recommendations' => '', 'raw_vql_query' => ''
];

// ---------------------------------------------------------------------
// 1. ACTION: CREATE NEW PLAYBOOK ROW (SEND COPIES TO DB & DISK)
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'create_playbook') {
    // Populate form data tracking variables from incoming POST payload parameters
    $form_data['title'] = trim($_POST['title']);
    $form_data['filename'] = trim($_POST['filename']);
    $form_data['threat_category'] = trim($_POST['threat_category']);
    $form_data['severity_level'] = trim($_POST['severity_level']);
    $form_data['target_artifacts'] = trim($_POST['target_artifacts']);
    $form_data['why_use_reason'] = trim($_POST['why_use_reason']);
    $form_data['filtering_recommendations'] = trim($_POST['filtering_recommendations']);
    $form_data['raw_vql_query'] = trim($_POST['raw_vql_query']);

    // Server-Side Verification: Ensure tracker placeholder is present inside VQL blocks
    if (strpos($form_data['raw_vql_query'], ':HUNT_ID') === false && strpos($form_data['raw_vql_query'], 'H-9824-ALPHA') === false) {
        $message = "Validation Error: Your raw VQL script block sequence must include a trailing tracker placeholder variable (e.g., :HUNT_ID or H-9824-ALPHA).";
        $msg_color = "#f85149";
    } elseif (empty($form_data['title']) || empty($form_data['filename'])) {
        $message = "Validation Error: Playbook Title and Target Storage Filename variables are strictly required.";
        $msg_color = "#f85149";
    } else {
        // Enforce safe file tracking suffix profiles
        if (substr(strtolower($form_data['filename']), -4) !== '.txt') {
            $form_data['filename'] .= '.txt';
        }

        ///////////////////////////**********
        try {
            $sql = "INSERT INTO playbooks (title, filename, threat_category, severity_level, target_artifacts, why_use_reason, filtering_recommendations, raw_vql_query)
                    VALUES (:title, :filename, :threat_category, :severity_level, :target_artifacts, :why_use_reason, :filtering_recommendations, :raw_vql_query)";
            $stmt = $pdo->prepare($sql);
            $stmt->execute([
                'title' => $form_data['title'], 'filename' => $form_data['filename'], 'threat_category' => $form_data['threat_category'],
                'severity_level' => $form_data['severity_level'], 'target_artifacts' => $form_data['target_artifacts'],
                'why_use_reason' => $form_data['why_use_reason'], 'filtering_recommendations' => $form_data['filtering_recommendations'],
                'raw_vql_query' => $form_data['raw_vql_query']
            ]);

            // DUAL PERSISTENCE SYNC: Write typed target artifacts list directly to disk text file
            file_put_contents("playbooks/" . basename($form_data['filename']), $form_data['target_artifacts']);

        ///////////////////////////**********

            $message = "Success: Playbook has been added to the database.";
            $msg_color = "#3fb950";
            // Flush tracking storage parameters back to baseline options upon submission success
            $form_data = array_map(function() { return ''; }, $form_data);
        } catch (PDOException $e) {
            $message = "Database Error: " . $e->getMessage();
            $msg_color = "#f85149";
        }
    } 
}

// ---------------------------------------------------------------------
// 2. ACTION: EDIT/UPDATE EXISTING PLAYBOOK ROW (SYNC ON MODIFICATION)
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'update_playbook') {
    $id = (int)$_POST['id'];
    $title = trim($_POST['title']);
    $threat_category = trim($_POST['threat_category']);
    $severity_level = trim($_POST['severity_level']);
    $target_artifacts = trim($_POST['target_artifacts']);
    $why_use_reason = trim($_POST['why_use_reason']);
    $filtering_recommendations = trim($_POST['filtering_recommendations']);
    $raw_vql_query = trim($_POST['raw_vql_query']);

    try {
        // First, fetch the existing playbook file parameters from the database row to resolve the file name securely
        $lookup_stmt = $pdo->prepare("SELECT filename FROM playbooks WHERE id = :id LIMIT 1");
        $lookup_stmt->execute(['id' => $id]);
        $existing_record = $lookup_stmt->fetch();

        if ($existing_record) {
            // Commit changes to database architecture
            $sql = "UPDATE playbooks 
                    SET title = :title, threat_category = :threat_category, severity_level = :severity_level, 
                        target_artifacts = :target_artifacts, why_use_reason = :why_use_reason, 
                        filtering_recommendations = :filtering_recommendations, raw_vql_query = :raw_vql_query 
                    WHERE id = :id";
            $stmt = $pdo->prepare($sql);
            $stmt->execute([
                'title' => $title, 'threat_category' => $threat_category, 'severity_level' => $severity_level,
                'target_artifacts' => $target_artifacts, 'why_use_reason' => $why_use_reason,
                'filtering_recommendations' => $filtering_recommendations, 'raw_vql_query' => $raw_vql_query,
                'id' => $id
            ]);

            // DUAL PERSISTENCE SYNC: Overwrite physical text file on disk using updated form box values!
            file_put_contents("playbooks/" . basename($existing_record['filename']), $target_artifacts);

            $message = "Success: Playbook details and physical disk storage variables updated successfully.";
            $msg_color = "#3fb950";
        } else {
            $message = "Update Error: Target playbook entity profile could not be found.";
            $msg_color = "#f85149";
        }
    } catch (PDOException $e) {
        $message = "Database Error: " . $e->getMessage();
        $msg_color = "#f85149";
    }
}

// ---------------------------------------------------------------------
// 3. ACTION: DELETE EXISTING PLAYBOOK ROW (PURGE FROM DB & DISK)
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'delete_playbook') {
    $id = (int)$_POST['id'];

    try {
        // Look up file name tracking variables before pruning the index row data
        $lookup_stmt = $pdo->prepare("SELECT filename FROM playbooks WHERE id = :id LIMIT 1");
        $lookup_stmt->execute(['id' => $id]);
        $record = $lookup_stmt->fetch();

        if ($record) {
            $target_file = "playbooks/" . basename($record['filename']);

            // Drop the entry row from database structures
            $delete_stmt = $pdo->prepare("DELETE FROM playbooks WHERE id = :id");
            $delete_stmt->execute(['id' => $id]);

            // Purge physical disk footprints completely
            if (file_exists($target_file)) {
                unlink($target_file);
            }

            $message = "Success: Playbook has been purged from index registries and physical repositories.";
            $msg_color = "#3fb950";
        } else {
            $message = "Delete Error: Target playbook profile could not be verified.";
            $msg_color = "#f85149";
        }
    } catch (PDOException $e) {
        $message = "Database Error: " . $e->getMessage();
        $msg_color = "#f85149";
    }
}

// =========================================================================
// RE-POPULATE THE DIRECTORY LOOP
// =========================================================================
$playbooks = $pdo->query("SELECT * FROM playbooks ORDER BY id ASC")->fetchAll();
?>



<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>HuntOps - Admin Dashboard</title>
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
        .btn-back { background: #161b22; color: var(--purple); border-color: rgba(210, 168, 255, 0.3); }
        .btn-back:hover { background: #21262d; border-color: var(--purple); }

        /* NAVIGATION TABS STYLES */
        .tab-navigation { display: flex; gap: 10px; margin-bottom: 25px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
        .tab-btn { background: #161b22; border: 1px solid var(--border); color: var(--text); padding: 10px 20px; border-radius: 6px; font-weight: bold; cursor: pointer; font-size: 14px; transition: all 0.2s; }
        .tab-btn:hover { border-color: var(--neon-blue); }
        .tab-btn.active { background: #1f6feb; border-color: #388bfd; color: #fff; }

        .panel-container { background: var(--bg-panel); border: 1px solid var(--border); border-radius: 8px; padding: 30px; box-sizing: border-box; flex: 1; }
        .panel-view { display: none; }
        .panel-view.active { display: block; }

        .panel-container h2 { margin-top: 0; font-weight: 500; font-size: 18px; color: #fff; margin-bottom: 6px; }
        .panel-desc { font-size: 13px; color: #8b949e; margin-top: 0; margin-bottom: 24px; }

        select, input[type="text"], textarea { width: 100%; padding: 12px; background: #06090e; border: 1px solid var(--border); border-radius: 6px; color: #fff; font-size: 14px; margin-bottom: 16px; box-sizing: border-box; }
        textarea { font-family: monospace; height: 110px; resize: vertical; }
        
        .btn-submit { background-color: #238636; color: #fff; border: none; padding: 12px 20px; border-radius: 6px; font-weight: bold; cursor: pointer; font-size: 14px; width: 100%; margin-top: 10px; }
        .btn-submit:hover { background-color: #2ea043; }
        .status-banner { padding: 12px; border-radius: 6px; margin-bottom: 20px; font-size: 14px; font-weight: bold; border: 1px solid; }
        label { font-size: 11px; color: #8b949e; display: block; margin-bottom: 6px; text-transform: uppercase; font-weight: bold; letter-spacing: 0.5px; }
        
        /* MANAGEMENT TABLE STYLING */
        .management-table { width: 100%; border-collapse: collapse; background: #0d1117; font-size: 14px; }
        .management-table th, .management-table td { border: 1px solid var(--border); padding: 14px; text-align: center; vertical-align: middle; }
        .management-table th { background-color: #161b22; color: #fff; font-weight: 500; }
        .btn-action-center { display: inline-flex; justify-content: center; align-items: center; padding: 6px 14px; border-radius: 4px; border: none; font-size: 12px; font-weight: bold; cursor: pointer; color: #fff; margin: 0 4px; }
        .btn-edit { background-color: #1f6feb; } .btn-edit:hover { background-color: #388bfd; }
        .btn-delete { background-color: #da3633; } .btn-delete:hover { background-color: #f85149; }
        
        /* MODAL OVERLAY ARCHITECTURE */
        .modal-overlay { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.75); justify-content: center; align-items: center; z-index: 1000; }
        .modal-content { background: var(--bg-panel); border: 1px solid var(--border); border-radius: 8px; padding: 30px; width: 580px; max-height: 85vh; overflow-y: auto; }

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
            <span class="brand-subtitle">Admin Dashboard</span>
        </div>
        <a href="dashboard.php" class="btn-utility btn-back">← Back to Library</a>
    </div>

    <?php if (!empty($message)): ?>
        <div class="status-banner" style="background: <?php echo $msg_color; ?>20; color: <?php echo $msg_color; ?>; border-color: <?php echo $msg_color; ?>40;">
            <?php echo htmlspecialchars($message); ?>
        </div>
    <?php endif; ?>

    <div class="tab-navigation">
        <button class="tab-btn active" onclick="switchTab('registryView', this)">📁 Manage Playbooks</button>
        <button class="tab-btn" onclick="switchTab('provisionView', this)">➕ Add New Playbook</button>
    </div>

    <div class="panel-container">
        
        <div id="registryView" class="panel-view active">
            <h2>Playbook Registry Directory</h2>
            <p class="panel-desc">Create, edit, or delete threat hunting guidelines stored in the platform.</p>
            
            <table class="management-table">
                <thead>
                    <tr>
                        <th style="width: 8%;">ID</th>
                        <th style="width: 40%;">Playbook Title Mapping</th>
                        <th style="width: 18%;">Threat Domain</th>
                        <th style="width: 14%;">Severity</th>
                        <th style="width: 20%;">Operational Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($playbooks as $book): ?>
                    <tr>
                        <td style="font-family: monospace; font-weight: bold; color: var(--neon-blue);"><?php echo $book['id']; ?></td>
                        <td style="text-align: left; font-weight: 500; color: #fff;"><?php echo htmlspecialchars($book['title']); ?></td>
                        <td><span style="color: var(--purple); font-weight: 600; font-size:12px;"><?php echo htmlspecialchars($book['threat_category']); ?></span></td>
                        <td><span style="color: <?php echo ($book['severity_level'] === 'Critical') ? 'var(--neon-red)' : 'var(--neon-blue)'; ?>; font-weight: bold;"><?php echo htmlspecialchars($book['severity_level']); ?></span></td>
                        <td>
                            <button class="btn-action-center btn-edit" onclick='triggerEditor(<?php echo json_encode($book, JSON_HEX_APOS | JSON_HEX_QUOT); ?>)'>Modify</button>
                            <form method="POST" action="admin.php" style="display:inline;" onsubmit="return confirm('Confirm removal loop? This deletes data entries from records permanently.');">
                                <input type="hidden" name="action" value="delete_playbook">
                                <input type="hidden" name="id" value="<?php echo $book['id']; ?>">
                                <button type="submit" class="btn-action-center btn-delete">Delete</button>
                            </form>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>

        <div id="provisionView" class="panel-view">
            <h2>Add New Playbook</h2>
            <p class="panel-desc">Create and save a new threat hunting playbook to the platform.</p>
            
            <form method="POST" action="admin.php">
                <input type="hidden" name="action" value="create_playbook">
                
                <label>Playbook Title</label>
                <input type="text" name="title" required placeholder="e.g., PowerShell Command Triage" autocomplete="off" value="<?php echo htmlspecialchars($form_data['title'] ?? ''); ?>">
                
                <label>Storage Filename (.txt)</label>
                <input type="text" name="filename" required placeholder="e.g., powershell_triage.txt" autocomplete="off" value="<?php echo htmlspecialchars($form_data['filename'] ?? ''); ?>">
                
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 20px;">
                    <div>
                        <label>Category</label>
                        <select name="threat_category">
                            <option value="Persistence" <?php echo (isset($form_data['threat_category']) && $form_data['threat_category'] === 'Persistence') ? 'selected' : ''; ?>>Persistence</option>
                            <option value="Initial Access" <?php echo (isset($form_data['threat_category']) && $form_data['threat_category'] === 'Initial Access') ? 'selected' : ''; ?>>Initial Access</option>
                            <option value="Lateral Movement" <?php echo (isset($form_data['threat_category']) && $form_data['threat_category'] === 'Lateral Movement') ? 'selected' : ''; ?>>Lateral Movement</option>
                            <option value="Exfiltration" <?php echo (isset($form_data['threat_category']) && $form_data['threat_category'] === 'Exfiltration') ? 'selected' : ''; ?>>Exfiltration</option>
                            <option value="Posture Analysis" <?php echo (isset($form_data['threat_category']) && $form_data['threat_category'] === 'Posture Analysis') ? 'selected' : ''; ?>>Posture Analysis</option>
                        </select>
                    </div>
                    <div>
                        <label>Severity Level</label>
                        <select name="severity_level">
                            <option value="Low" <?php echo (isset($form_data['severity_level']) && $form_data['severity_level'] === 'Low') ? 'selected' : ''; ?>>Low</option>
                            <option value="Medium" <?php echo (isset($form_data['severity_level']) && $form_data['severity_level'] === 'Medium') ? 'selected' : ''; ?>>Medium</option>
                            <option value="High" <?php echo (isset($form_data['severity_level']) && $form_data['severity_level'] === 'High') ? 'selected' : ''; ?>>High</option>
                            <option value="Critical" <?php echo (isset($form_data['severity_level']) && $form_data['severity_level'] === 'Critical') ? 'selected' : ''; ?>>Critical</option>
                        </select>
                    </div>
                </div>

                <label>Target Artifacts</label>
                <textarea name="target_artifacts" placeholder="• Windows OS hosts: Windows.System.Powershell.PSReadline&#10;• Windows OS hosts: Windows.EventLogs.EvtxHunter(4104)"><?php echo htmlspecialchars($form_data['target_artifacts'] ?? ''); ?></textarea>

                <label>Description (Why use this playbook?)</label>
                <textarea name="why_use_reason" placeholder="Explain the background or context for this hunt..."><?php echo htmlspecialchars($form_data['why_use_reason'] ?? ''); ?></textarea>

                <label>Analysis & Filtering Guide</label>
                <textarea name="filtering_recommendations" placeholder="Provide tips for reviewing the results or filtering out safe activity..."><?php echo htmlspecialchars($form_data['filtering_recommendations'] ?? ''); ?></textarea>

                <label>VQL Query Code</label>
                <textarea name="raw_vql_query" required placeholder="SELECT * FROM source(...) WHERE ... :HUNT_ID" style="height: 100px;"><?php echo htmlspecialchars($form_data['raw_vql_query'] ?? ''); ?></textarea>

                <button type="submit" class="btn-submit">Save Playbook to Database</button>
            </form>
        </div>

    </div>

    <div class="modal-overlay" id="editorModal">
        <div class="modal-content">
            <h2 style="margin-top: 0; color: var(--neon-blue); border-bottom: 1px solid var(--border); padding-bottom:10px;">Modify Playbook Workspace</h2>
            <form method="POST" action="admin.php">
                <input type="hidden" name="action" value="update_playbook">
                <input type="hidden" name="id" id="editNodeId">

                <label>Strategy Title</label>
                <input type="text" name="title" id="editTitle" required autocomplete="off">

                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 20px;">
                    <div>
                        <label>Category</label>
                        <select name="threat_category" id="editCategory">
                            <option value="Persistence">Persistence</option>
                            <option value="Initial Access">Initial Access</option>
                            <option value="Lateral Movement">Lateral Movement</option>
                            <option value="Exfiltration">Exfiltration</option>
                            <option value="Posture Analysis">Posture Analysis</option>
                        </select>
                    </div>
                    <div>
                        <label>Severity Level</label>
                        <select name="severity_level" id="editSeverity">
                            <option value="Low">Low</option>
                            <option value="Medium">Medium</option>
                            <option value="High">High</option>
                            <option value="Critical">Critical</option>
                        </select>
                    </div>
                </div>

                <label>Target Artifacts</label>
                <textarea name="target_artifacts" id="editArtifacts"></textarea>

                <label>Description (Why use this playbook?)</label>
                <textarea name="why_use_reason" id="editWhyReason"></textarea>

                <label>Analysis & Filtering Guide</label>
                <textarea name="filtering_recommendations" id="editFiltering"></textarea>

                <label>VQL Query Code</label>
                <textarea name="raw_vql_query" id="editVql" style="height: 120px;" required></textarea>

                <div style="display: flex; gap: 12px; margin-top: 15px;">
                    <button type="button" class="btn-submit" style="background:#333a41;" onclick="closeModal()">Cancel</button>
                    <button type="submit" class="btn-submit">Apply Changes</button>
                </div>
            </form>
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
        // Tab Navigation Controller Logic
        function switchTab(viewId, btnNode) {
            document.querySelectorAll('.panel-view').forEach(view => view.classList.remove('active'));
            document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
            
            document.getElementById(viewId).classList.add('active');
            btnNode.classList.add('active');
        }

        // AUTO-ROUTING LOGIC: Keep user targeted on Tab 2 if server hits a warning threshold
        document.addEventListener("DOMContentLoaded", function() {
            <?php if (!empty($message) && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'create_playbook'): ?>
                const addNewTabBtn = document.querySelector(".tab-btn[onclick*='provisionView']");
                if (addNewTabBtn) {
                    switchTab('provisionView', addNewTabBtn);
                }
            <?php endif; ?>
        });

        // Modal State Managers
        function openModal() { document.getElementById('editorModal').style.display = 'flex'; }
        function closeModal() { document.getElementById('editorModal').style.display = 'none'; }

        // Trigger Data Editor Workspace Pop-up
        function triggerEditor(bookObj) {
            document.getElementById("editNodeId").value = bookObj.id;
            document.getElementById("editTitle").value = bookObj.title;
            document.getElementById("editCategory").value = bookObj.threat_category;
            document.getElementById("editSeverity").value = bookObj.severity_level;
            document.getElementById("editArtifacts").value = bookObj.target_artifacts;
            document.getElementById("editWhyReason").value = bookObj.why_use_reason;
            document.getElementById("editFiltering").value = bookObj.filtering_recommendations;
            document.getElementById("editVql").value = bookObj.raw_vql_query;
            openModal();
        }
    </script>
</body>
</html>
