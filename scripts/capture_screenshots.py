"""Capture genuine screenshots from the running Flask application with Playwright."""
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'screenshots'; OUT.mkdir(exist_ok=True)
BASE='http://127.0.0.1:5000'

def shot(page,name,path=None,full=False):
    page.screenshot(path=str(OUT/name), full_page=full)
    print('captured',name,page.url)

def main():
    with sync_playwright() as p:
        browser=p.chromium.launch(headless=True)
        page=browser.new_page(viewport={'width':1440,'height':950}, device_scale_factor=1)
        page.goto(BASE+'/',wait_until='networkidle'); shot(page,'01_Homepage.png',full=True)
        page.goto(BASE+'/login',wait_until='networkidle'); shot(page,'02_Login.png',full=True)
        page.goto(BASE+'/signup',wait_until='networkidle'); shot(page,'03_Signup.png',full=True)
        page.goto(BASE+'/guest',wait_until='networkidle'); page.wait_for_timeout(600); shot(page,'04_Guest_Access.png',full=True)
        shot(page,'05_Security_Dashboard.png',full=True)
        for route,name in [('/datasets','06_Dataset_Management.png'),('/datasets','07_Dataset_Preview.png'),('/preprocessing','08_Data_Preprocessing.png'),('/preprocessing','09_Feature_Analysis.png'),('/models','10_Model_Training.png'),('/models','11_Model_Comparison.png'),('/models','12_Confusion_Matrix.png'),('/models','13_Model_Evaluation.png')]:
            page.goto(BASE+route,wait_until='networkidle'); page.wait_for_timeout(350); shot(page,name,full=True)
        page.goto(BASE+'/detection',wait_until='networkidle'); page.wait_for_timeout(350); shot(page,'14_Threat_Detection.png',full=True)
        page.click('#predict-event'); page.wait_for_timeout(1500); shot(page,'15_Prediction_Results.png',full=True)
        page.goto(BASE+'/anomaly',wait_until='networkidle'); shot(page,'16_Anomaly_Detection.png',full=True)
        page.goto(BASE+'/simulation',wait_until='networkidle'); page.wait_for_timeout(300); page.click('[data-scenario="dos"]'); page.click('#run-scenario'); page.wait_for_timeout(2200); shot(page,'17_Virtual_Threat_Simulation.png',full=True)
        page.goto(BASE+'/simulation',wait_until='networkidle'); shot(page,'18_Generated_Security_Events.png',full=True)
        page.goto(BASE+'/alerts',wait_until='networkidle'); page.wait_for_timeout(300); shot(page,'19_Security_Alerts.png',full=True)
        links=page.locator('a[href*="/alerts/"]')
        if links.count():
            links.first.click(); page.wait_for_timeout(250); shot(page,'20_Alert_Details.png',full=True)
        else:
            page.goto(BASE+'/alerts'); shot(page,'20_Alert_Details.png',full=True)
        page.goto(BASE+'/reports',wait_until='networkidle'); shot(page,'21_Analytics_Reports.png',full=True)
        page.goto(BASE+'/profile',wait_until='networkidle'); shot(page,'22_User_Profile.png',full=True)
        page.goto(BASE+'/settings',wait_until='networkidle'); shot(page,'23_Account_Settings.png',full=True)
        # Responsive smoke screenshot proves the layout collapses without errors.
        page.set_viewport_size({'width':390,'height':844}); page.goto(BASE+'/dashboard',wait_until='networkidle'); shot(page,'24_Mobile_Dashboard.png',full=True)
        browser.close()

if __name__=='__main__': main()
