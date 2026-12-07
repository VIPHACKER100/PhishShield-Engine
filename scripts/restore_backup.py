"""
Restore Backup Utility — Restores models, data, and registries from backup snapshots. (Phase 34)
"""
import os
import shutil
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from src.utils.logger import logger

def restore_backup(backup_id: str, backup_dir: str = "backups"):
    """
    Restores the system state closely matching the given backup ID.
    In a true prod scenario, this would pull from an S3 or GCP bucket.
    """
    target_backup = os.path.join(backup_dir, backup_id)
    if not os.path.exists(target_backup):
        logger.error("Backup %s not found.", target_backup)
        return False

    logger.info("Restoring from backup %s...", backup_id)
    
    # Copy back core models, data, and experiments
    models_src = os.path.join(target_backup, "models")
    data_src = os.path.join(target_backup, "data")
    exp_src = os.path.join(target_backup, "experiments")
    
    if os.path.exists(models_src):
        os.makedirs("models", exist_ok=True)
        shutil.copytree(models_src, "models", dirs_exist_ok=True)

    if os.path.exists(data_src):
        os.makedirs("data", exist_ok=True)
        shutil.copytree(data_src, "data", dirs_exist_ok=True)

    if os.path.exists(exp_src):
        os.makedirs("experiments", exist_ok=True)
        shutil.copytree(exp_src, "experiments", dirs_exist_ok=True)

    logger.info("Restore complete.")
    return True

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python restore_backup.py <backup_id>")
        sys.exit(1)
    restore_backup(sys.argv[1])
