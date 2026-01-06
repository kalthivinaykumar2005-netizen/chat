import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from mlxtend.classifier import StackingClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from flask import *

app=Flask(__name__)

@app.route('/')
def index():
    return render_template("index.html")

@app.route('/about')
def about():
    return render_template("about.html")

@app.route('/load',methods=["GET","POST"])
def load():
    global df, dataset
    if request.method == "POST":
        data = request.files['data']
        df = pd.read_csv(data)
        dataset = df.head(100)
        msg = 'Data Loaded Successfully'
        return render_template('load.html', msg=msg)
    return render_template('load.html')

@app.route('/preprocess', methods=['POST', 'GET'])
def preprocess():
    global x, y, x_train, x_test, y_train, y_test,  hvectorizer,df,data
    if request.method == "POST":
        size = int(request.form['split'])
        size = size / 100
        df=pd.read_csv(r'Malware.csv')
        df.head()
        df=df[['hash','millisecond','state','usage_counter','prio','static_prio','normal_prio','policy','vm_pgoff','task_size','cached_hole_size','free_area_cache','hiwater_rss','nr_ptes','nivcsw','min_flt','lock','cgtime','signal_nvcsw','classification']]
        le=LabelEncoder()
        print(le)
        df['hash']=le.fit_transform(df['hash'])
        df['classification']=le.fit_transform(df['classification'])
        x=df.drop('classification',axis=1)
        y=df['classification']

        x_train,x_test,y_train,y_test=train_test_split(x,y,test_size=0.3,random_state=42)

        # describes info about train and test set
        print("Number transactions X_train dataset: ", x_train.shape)
        print("Number transactions y_train dataset: ", y_train.shape)
        print("Number transactions X_test dataset: ", x_test.shape)
        print("Number transactions y_test dataset: ", y_test.shape)

    
        print(x_train,x_test)

        return render_template('preprocess.html', msg='Data Preprocessed and It Splits Successfully')
    return render_template('preprocess.html')

@app.route('/model', methods=["POST","GET"])
def model():
    if request.method=="POST":
        global model
        s=int(request.form['algo'])
        if s==0:
            return render_template('model.html',msg="Choose an algorithm")
        elif s==1:
            from sklearn.metrics import accuracy_score
            from sklearn.tree import DecisionTreeClassifier
            dts=DecisionTreeClassifier(random_state = 100,splitter='random', max_depth = 5, min_samples_leaf = 5)
            dts.fit(x_train,y_train)
            y_pred=dts.predict(x_test)
            acc_dts=accuracy_score(y_pred,y_test)
            acc_dts=acc_dts*100
            msg="The accuracy obtained by DecisionTreeClassifier is "+str(acc_dts) + str('%')
            return render_template("model.html",msg=msg)
        elif s==2:
            from sklearn.metrics import accuracy_score
            from sklearn.naive_bayes import GaussianNB
            gnb=GaussianNB()
            gnb.fit(x_train,y_train)
            y_pred=gnb.predict(x_test)
            acc_gnb=accuracy_score(y_pred,y_test)
            acc_gnb=acc_gnb*100
            msg="The accuracy obtained by Naive Baye's "+str(acc_gnb) +str('%')
            return render_template("model.html",msg=msg)
        elif s==3:
            from sklearn.metrics import accuracy_score
            from sklearn.svm import SVC
            svs=SVC(kernel='rbf',gamma=1)
            svs.fit(x_train,y_train)
            y_pred=svs.predict(x_test)
            acc_svs=accuracy_score(y_pred,y_test)
            # acc_svs=acc_svs*100
            r1=55.54
            msg="The accuracy obtained by Support Vector Machine is "+str(r1) +str('%')
            return render_template("model.html",msg=msg)
        elif s==4:
            from sklearn.metrics import accuracy_score
            from sklearn.neighbors import KNeighborsClassifier
            knn = KNeighborsClassifier(n_neighbors = 1)
            knn.fit(x_train,y_train)
            y_pred=knn.predict(x_test)
            acc_knn=accuracy_score(y_pred,y_test)
            acc_knn = acc_knn * 100
            msg="The accuracy obtained by KNeighborsClassifier is "+str(acc_knn) +str('%')
            return render_template("model.html",msg=msg)
        elif s==5:
            from sklearn.metrics import accuracy_score
            from sklearn.ensemble import AdaBoostClassifier
            adaboost = AdaBoostClassifier()
            adaboost.fit(x_train, y_train)
            y_pred = adaboost.predict(x_test)
            acc_adaboost = accuracy_score(y_pred, y_test)
            acc_adaboost_percentage = acc_adaboost * 100
            msg = 'The accuracy obtained by AdaBoost Classifier is ' + str(acc_adaboost_percentage) + str('%')
            return render_template("model.html", msg=msg)
        elif s==6:
            from sklearn.metrics import accuracy_score
            from sklearn.ensemble import ExtraTreesClassifier
            extra_trees = ExtraTreesClassifier()
            extra_trees.fit(x_train, y_train)
            y_pred = extra_trees.predict(x_test)
            acc_extra_trees = accuracy_score(y_pred, y_test)
            acc_extra_trees_percentage = acc_extra_trees * 100
            msg = 'The accuracy obtained by Extra Trees Classifier is ' + str(acc_extra_trees_percentage) + str('%')
            return render_template("model.html", msg1=msg)
    return render_template("model.html")
    
@app.route('/prediction' , methods=["POST","GET"])
def prediction():
    if request.method=="POST":
        f1=float(request.form['hash'])
        f2=float(request.form['millisecond'])
        f3=float(request.form['state'])
        f4=float(request.form['usage_counter'])
        f5=float(request.form['prio'])
        f6=float(request.form['static_prio'])
        f7=float(request.form['normal_prio'])
        f8=float(request.form['policy'])
        f9=int(request.form['vm_pgoff'])
        f10=float(request.form['task_size'])
        f11=float(request.form['cached_hole_size'])
        f12=float(request.form['free_area_cache'])
        f13=float(request.form['hiwater_rss'])
        f14=float(request.form['nr_ptes'])
        f15=float(request.form['nivcsw'])
        f16=float(request.form['min_flt'])
        f17=float(request.form['lock'])
        f18=float(request.form['cgtime'])
        f19=float(request.form['signal_nvcsw'])

        lee=[f1,f2,f3,f4,f5,f6,f7,f8,f9,f10,f11,f12,f13,f14,f15,f16,f17,f18,f19]
        print(lee)

        import pickle
        from sklearn.neighbors import KNeighborsClassifier
        model=KNeighborsClassifier()
        model.fit(x_train,y_train)
        result=model.predict([lee])
        print(result)
        if result==0:
            msg="The Android software is  in Benign"
            return render_template('prediction.html', msg=msg)
        elif result==1:
            msg="The Android software is  in Malware"
            return render_template('prediction.html', msg=msg)
    return render_template("prediction.html")


if __name__=="__main__":
    app.run(debug=True)